// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-drivers-virtio — virtio-mmio transport probe + skeleton driver.

#![no_std]
#![feature(generic_const_exprs)]
#![allow(incomplete_features)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;
extern crate narf_io;

pub mod balloon_pci;
pub mod blk;
pub mod blk_mq;
pub mod blk_pci;
pub mod class_blk;
pub mod console_pci;
pub mod crypto_pci;
pub mod fs_pci;
pub mod gpio_pci;
pub mod gpu_pci;
pub mod i2c_pci;
pub mod indirect_desc;
pub mod input_pci;
pub mod iommu_pci;
pub mod mem_pci;
pub mod mmio_legacy;
pub mod net_pci;
pub mod p9_pci;
pub mod packed;
pub mod pci;
pub mod pmem_pci;
pub mod queue;
pub mod rng_pci;
pub mod scsi_config;
pub mod scsi_pci;
pub(crate) mod sleep;
pub mod snd_pci;
pub mod vhost_model;
pub mod video_pci;
pub mod vsock_pci;

mod blk_mq_tests;
mod e2e_tests;
mod mmio_tests;
mod queue_tests;
mod tests;

/// Stage::Subsys initcalls — register every virtio-PCI driver with
/// the bus match table. Each call is idempotent on its own; the
/// `register` function only adds entries.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    // `virtio-blk-module-only` leaves virtio-blk to `virtio_blk.ko`
    // (`narf-drivers-virtio-blk`).
    #[cfg(not(feature = "virtio-blk-module-only"))]
    narf_init::register(Stage::Subsys, "virtio-blk-pci", || {
        blk_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-net-pci", || {
        net_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-rng-pci", || {
        rng_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-balloon-pci", || {
        balloon_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-input-pci", || {
        input_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-gpu-pci", || {
        gpu_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-i2c-pci", || {
        i2c_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-gpio-pci", || {
        gpio_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-crypto-pci", || {
        crypto_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-mem-pci", || {
        mem_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-pmem-pci", || {
        pmem_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-video-pci", || {
        video_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-snd-pci", || {
        snd_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-iommu-pci", || {
        iommu_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-scsi-pci", || {
        scsi_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-9p-pci", || {
        p9_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-fs-pci", || {
        fs_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-vsock-pci", || {
        vsock_pci::register_pci_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "virtio-console-pci", || {
        console_pci::register_pci_driver();
        InitResult::Ok
    });
    // Stage::Late so it runs after pci-probe-all has bound any
    // virtio-keyboard / virtio-tablet / virtio-mouse devices. The
    // pump task drains every bound virtio-input device's eventQ on
    // a 16 ms cadence, pushing translated KeyEvent / PointerEvent
    // items onto the global narf_input ring. Without this the GTK
    // QEMU window's keyboard input lands in the device queue but
    // never reaches the kernel.
    narf_init::register(Stage::Late, "virtio-input-pump", || {
        if !input_pci::is_probed() {
            return InitResult::NotPresent;
        }
        spawn_input_pump_task();
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "virtio-iommu-event-pump", || {
        if !iommu_pci::is_probed() {
            return InitResult::NotPresent;
        }
        iommu_pci::spawn_event_pump();
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "virtio-mem-config-pump", || {
        if !mem_pci::is_probed() {
            return InitResult::NotPresent;
        }
        mem_pci::spawn_config_pump();
        InitResult::Ok
    });
}

/// Spawn one drain task per bound `VirtioInputPci`. Each task awaits
/// the device's MSI-X vector when available (zero-latency wake on
/// keystroke / pointer motion), or falls back to a 16 ms polling
/// cadence when MSI-X wasn't successfully bound. After every drain
/// the task also calls `sync_leds()`, which sends the LEDs of the evdev node
/// that changed to the device's statusQ.
///
/// One task per controller (instead of a single global pump) so a
/// busy keyboard doesn't get throttled by a quiescent tablet's
/// sleep, and so the IRQ wait genuinely fires only on the device
/// it's bound to.
fn spawn_input_pump_task() {
    // 16 ms in TSC cycles at the typical 3.3 GHz ballpark (53 Mcyc).
    // Used as a fallback only — IRQ-driven path doesn't burn CPU
    // for quiescent devices.
    const PUMP_CYCLES: u64 = 53_000_000;
    let n = input_pci::count();
    for idx in 0..n {
        // Capture the device's MSI-X vector at spawn time. probe()
        // calls enable_msix before adding the device to the
        // controller Vec, so by the time this task runs `irq_vector`
        // is either set or permanently None for this device.
        let irq = input_pci::with_at(idx, |c| c.irq_vector).flatten();
        // Stackful: virtio-input pump awaits IRQ or sleep
        // periodically; preemption-capped against real-HW IRQ
        // delivery quirks. Declared DRIVER_3 (#4011 S4): the
        // event/status queues label DRIVER_3 and events report by
        // value into the input ring; registration was the FRAME
        // probe phase before this spawn.
        narf_scheduler::spawn_stackful_in_domain(
            async move {
                loop {
                    if let Some(v) = irq {
                        // 100 ms deadline so if the IRQ stops
                        // delivering (real-HW MSI-X misconfig), we
                        // still re-poll the device every cycle. The
                        // drain_events() call below works the same
                        // whether woken by IRQ or timeout.
                        let _ = narf_interrupts::wait_for_irq_until(
                            v,
                            narf_time::Deadline::after_ms(100),
                        )
                        .await;
                    } else {
                        narf_time::sleep_cycles(PUMP_CYCLES).await;
                    }
                    let _ = input_pci::with_at(idx, |c| {
                        let _ = c.drain_events();
                        c.sync_leds();
                    });
                }
            },
            narf_lib::id::DomainId::DRIVER_3,
        );
    }
}

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_bus::{BusDevice, BusKind};
use narf_drivers::{Driver, DriverEnv, DriverFuture};

// ── VirtioMmioDevice ────────────────────────────────────────────────

/// A probed virtio-mmio transport.
#[derive(Debug)]
pub struct VirtioMmioDevice {
    /// Kernel VA of the mapped register window. The *physical* base stays
    /// in the bus descriptor (`BusKind::VirtioMmio`), where it belongs; this
    /// type only ever dereferences, so it stores only what it dereferences.
    regs: u64,
    device_id: u32,
    vendor_id: u32,
    version: u32,
    /// The window is this transport's until it drops. `None` for registers
    /// that [`Self::probe_raw`] was handed.
    _window: Option<narf_bus::MmioClaim>,
}

impl VirtioMmioDevice {
    pub const MAGIC: u32 = 0x7472_6976; // "virt"

    // Registers offsets (VirtIO 1.2 §4.2.2)
    pub const REG_MAGIC: u64 = 0x000;
    pub const REG_VERSION: u64 = 0x004;
    pub const REG_DEVICE_ID: u64 = 0x008;
    pub const REG_VENDOR_ID: u64 = 0x00c;
    pub const REG_DEVICE_FEATURES: u64 = 0x010;
    pub const REG_DEVICE_FEATURES_SEL: u64 = 0x014;
    pub const REG_DRIVER_FEATURES: u64 = 0x020;
    pub const REG_DRIVER_FEATURES_SEL: u64 = 0x024;
    pub const REG_QUEUE_SEL: u64 = 0x030;
    pub const REG_QUEUE_NUM_MAX: u64 = 0x034;
    pub const REG_QUEUE_NUM: u64 = 0x038;
    pub const REG_QUEUE_READY: u64 = 0x044;
    pub const REG_QUEUE_NOTIFY: u64 = 0x050;
    pub const REG_INTERRUPT_STATUS: u64 = 0x060;
    pub const REG_INTERRUPT_ACK: u64 = 0x064;
    pub const REG_STATUS: u64 = 0x070;
    pub const REG_QUEUE_DESC_LOW: u64 = 0x080;
    pub const REG_QUEUE_DESC_HIGH: u64 = 0x084;
    pub const REG_QUEUE_DRIVER_LOW: u64 = 0x090;
    pub const REG_QUEUE_DRIVER_HIGH: u64 = 0x094;
    pub const REG_QUEUE_DEVICE_LOW: u64 = 0x0a0;
    pub const REG_QUEUE_DEVICE_HIGH: u64 = 0x0a4;
    pub const REG_CONFIG_GENERATION: u64 = 0x0fc;
    pub const REG_CONFIG: u64 = 0x100;

    /// Probe a bus device that claims to be a virtio-mmio transport.
    ///
    /// # Safety
    /// `d.kind` must carry a `VirtioMmio { base, len, .. }` describing a real
    /// virtio-mmio register window; this maps it and reads the
    /// magic/version/device-id registers.
    pub unsafe fn probe(d: &BusDevice) -> Result<Self, ProbeError> {
        let BusKind::VirtioMmio { base, len, .. } = d.kind else {
            return Err(ProbeError::NotVirtioMmio);
        };
        // The descriptor carries the window's *physical* address, which is
        // what a bus descriptor should carry. Map it before touching it: the
        // kernel does not identity-map MMIO, and the direct map is write-back
        // where these registers need uncached Device memory. This used to
        // dereference the physical address directly, which worked only
        // because aarch64 still identity-maps and QEMU x86 presents virtio
        // over PCI rather than MMIO.
        // SAFETY: the bus enumerator reported this window from the firmware's
        // own description of the device, and we own it while mapped.
        // SAFETY: the bus enumerator reported this window from the firmware's
        // own description of the device, and we own it while mapped.
        // `ioremap` handles the sub-page length (a virtio-mmio window is 0x200
        // bytes) and `va()` gives back the window's first byte.
        let window = unsafe { narf_bus::claim_mmio(base.raw(), len, "virtio-mmio") }
            .map_err(|_| ProbeError::MapFailed)?;
        // SAFETY: the claim is a live register window, which is exactly
        // probe_raw's requirement.
        let mut device = unsafe { Self::probe_raw(window.region().virt) }?;
        device._window = Some(window);
        Ok(device)
    }

    /// Probe a virtio-mmio transport at a raw physical/identity-mapped base.
    ///
    /// # Safety
    /// `base_raw` must be the base of a live, mapped virtio-mmio register
    /// window at least `REG_VENDOR_ID + 4` bytes long, or 0, which is
    /// rejected without any dereference. This performs volatile
    /// reads at `base_raw + {0, REG_VERSION, REG_DEVICE_ID, REG_VENDOR_ID}`.
    pub unsafe fn probe_raw(base_raw: u64) -> Result<Self, ProbeError> {
        // SAFETY: caller guarantees `base_raw` is a live, mapped virtio-mmio
        // window large enough for the four 4-byte register reads below; each
        // offset (0, REG_VERSION, REG_DEVICE_ID, REG_VENDOR_ID) is a 4-byte
        // aligned MMIO register defined by the virtio-mmio layout.
        // A null base is never a live register window. Callers probe with
        // `probe_raw(0)` to mean "no virtio-mmio device here"; that must not
        // depend on physical address 0 happening to be mapped, which is no
        // longer true now that the kernel's low identity map is gone.
        if base_raw == 0 {
            return Err(ProbeError::WrongMagic);
        }
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            let magic = core::ptr::read_volatile(base_raw as *const u32);
            if magic != Self::MAGIC {
                return Err(ProbeError::WrongMagic);
            }

            let version = core::ptr::read_volatile((base_raw + Self::REG_VERSION) as *const u32);
            if version != 1 && version != 2 {
                return Err(ProbeError::UnsupportedVersion);
            }

            let device_id =
                core::ptr::read_volatile((base_raw + Self::REG_DEVICE_ID) as *const u32);
            if device_id == 0 {
                return Err(ProbeError::EmptySlot);
            }

            let vendor_id =
                core::ptr::read_volatile((base_raw + Self::REG_VENDOR_ID) as *const u32);

            Ok(Self {
                regs: base_raw,
                device_id,
                vendor_id,
                version,
                _window: None,
            })
        }
    }

    pub fn device_id(&self) -> u32 {
        self.device_id
    }
    pub fn vendor_id(&self) -> u32 {
        self.vendor_id
    }
    pub fn version(&self) -> u32 {
        self.version
    }
    /// Kernel VA of the mapped register window. Not a physical address —
    /// for that, read the `BusKind::VirtioMmio` descriptor.
    pub fn regs_va(&self) -> u64 {
        self.regs
    }

    /// Read a transport register, ordered before every later load (the
    /// used index after `InterruptStatus`, Linux `readl`).
    #[inline]
    pub fn read_u32(&self, offset: u64) -> u32 {
        // SAFETY: `self.regs` was validated by `probe_raw` to be a live mapped
        // virtio-mmio window; callers pass a 4-byte-aligned register `offset`
        // within that window, so this read targets valid MMIO.
        unsafe { narf_arch::mmio::read32(self.regs + offset) }
    }

    /// Write a transport register, ordered after every earlier store (the
    /// ring entries before `QueueNotify`, Linux `writel`).
    #[inline]
    pub fn write_u32(&self, offset: u64, val: u32) {
        // SAFETY: `self.regs` was validated by `probe_raw` to be a live mapped
        // virtio-mmio window; callers pass a 4-byte-aligned register `offset`
        // within that window, so this write targets valid MMIO.
        unsafe { narf_arch::mmio::write32(self.regs + offset, val) }
    }

    /// The full 64-bit device-feature bitmap (VirtIO 1.2 §4.2.2):
    /// `DeviceFeaturesSel` picks the 32-bit word `DeviceFeatures`
    /// returns, so word 1 — where VERSION_1 (bit 32) and
    /// ACCESS_PLATFORM (bit 33) live — needs its own select+read.
    /// Linux `vm_get_features` does exactly this pair of reads.
    pub fn read_device_features(&self) -> u64 {
        self.write_u32(Self::REG_DEVICE_FEATURES_SEL, 0);
        let lo = self.read_u32(Self::REG_DEVICE_FEATURES) as u64;
        self.write_u32(Self::REG_DEVICE_FEATURES_SEL, 1);
        let hi = self.read_u32(Self::REG_DEVICE_FEATURES) as u64;
        lo | (hi << 32)
    }

    /// Write the full 64-bit driver-feature bitmap, low word first
    /// (Linux `vm_set_features`).
    pub fn write_driver_features(&self, features: u64) {
        self.write_u32(Self::REG_DRIVER_FEATURES_SEL, 0);
        self.write_u32(Self::REG_DRIVER_FEATURES, features as u32);
        self.write_u32(Self::REG_DRIVER_FEATURES_SEL, 1);
        self.write_u32(Self::REG_DRIVER_FEATURES, (features >> 32) as u32);
    }

    /// Current `Status` register (§4.2.2). After writing 0 the driver
    /// must read it back until it reads 0 before touching the device
    /// again (§3.1.1 step 1); `reset` below owns that wait.
    pub fn status(&self) -> u32 {
        self.read_u32(Self::REG_STATUS)
    }

    pub fn set_status(&self, status: u32) {
        self.write_u32(Self::REG_STATUS, status);
    }

    /// Reset the device and wait for the reset to complete (status
    /// reads back 0), bounded by `deadline`. `false` on timeout: the
    /// device is wedged and must not be driven further. Linux
    /// `virtio_mmio_reset` writes 0 and polls the same way.
    pub fn reset(&self, deadline: narf_time::Deadline) -> bool {
        self.set_status(0);
        narf_scheduler::responsive_spin_until(|| self.status() == 0, deadline)
    }

    /// One 32-bit word of device-specific configuration at
    /// `REG_CONFIG + off` (§4.2.2). Callers bracket multi-word reads
    /// with `REG_CONFIG_GENERATION` (§2.4) so a config change cannot
    /// tear the snapshot.
    pub fn read_config_u32(&self, off: u64) -> u32 {
        self.read_u32(Self::REG_CONFIG + off)
    }

    pub fn config_generation(&self) -> u32 {
        self.read_u32(Self::REG_CONFIG_GENERATION)
    }

    /// The want-mask [`Self::bring_up`] negotiates from: the class's
    /// own `want` plus the transport features every class takes when
    /// offered — VERSION_1 (mandatory), ACCESS_PLATFORM and
    /// EVENT_IDX, mirroring the PCI shared bring-up (#4102). Pure.
    pub fn bring_up_want(want: u64) -> u64 {
        want | (1u64 << VIRTIO_F_VERSION_1)
            | (1u64 << VIRTIO_F_ACCESS_PLATFORM)
            | (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX)
    }

    /// Modern virtio-mmio bring-up (VirtIO 1.2 §3.1.1, §4.2.3):
    /// reset + wait, ACKNOWLEDGE/DRIVER, negotiate `want` plus the
    /// transport features, FEATURES_OK verified, FAILED set on
    /// rejection (Linux `virtio_dev_probe` leaves it so). Returns
    /// the negotiated bitmap; the caller sets up queues
    /// ([`Self::setup_queue`], `set_event_idx` when EVENT_IDX was
    /// negotiated) and finishes with [`Self::driver_ok`]. This is
    /// the transport half every mmio class binding (net/console/
    /// rng/input, #4104) shares instead of hand-rolling; only blk
    /// bound over mmio before, with its own sequence.
    pub fn bring_up(&self, want: u64) -> Result<u64, ProbeError> {
        if !self.reset(narf_time::Deadline::after_ms(1_000)) {
            return Err(ProbeError::UnsupportedVersion);
        }
        self.set_status(VIRTIO_STATUS_ACKNOWLEDGE);
        self.set_status(VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);
        let offered = self.read_device_features();
        let Some(negotiated) = negotiate_features(offered, Self::bring_up_want(want)) else {
            self.set_status(self.status() | VIRTIO_STATUS_FAILED);
            return Err(ProbeError::UnsupportedVersion);
        };
        self.write_driver_features(negotiated);
        self.set_status(
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK,
        );
        if self.status() & VIRTIO_STATUS_FEATURES_OK == 0 {
            self.set_status(self.status() | VIRTIO_STATUS_FAILED);
            return Err(ProbeError::UnsupportedVersion);
        }
        Ok(negotiated)
    }

    /// Program queue `idx` from `layout` and enable it (§4.2.3
    /// steps: QueueSel, QueueNumMax check, QueueNum, descriptor/
    /// driver/device addresses, QueueReady). `false` when the
    /// queue does not exist or the layout exceeds QueueNumMax.
    pub fn setup_queue(&self, idx: u32, layout: &crate::queue::VirtqueueLayout) -> bool {
        self.write_u32(Self::REG_QUEUE_SEL, idx);
        let max = self.read_u32(Self::REG_QUEUE_NUM_MAX);
        if max == 0 || u32::from(layout.capacity()) > max {
            return false;
        }
        self.write_u32(Self::REG_QUEUE_NUM, u32::from(layout.capacity()));
        self.write_u32(Self::REG_QUEUE_DESC_LOW, layout.desc_table().raw() as u32);
        self.write_u32(
            Self::REG_QUEUE_DESC_HIGH,
            (layout.desc_table().raw() >> 32) as u32,
        );
        self.write_u32(Self::REG_QUEUE_DRIVER_LOW, layout.avail_ring().raw() as u32);
        self.write_u32(
            Self::REG_QUEUE_DRIVER_HIGH,
            (layout.avail_ring().raw() >> 32) as u32,
        );
        self.write_u32(Self::REG_QUEUE_DEVICE_LOW, layout.used_ring().raw() as u32);
        self.write_u32(
            Self::REG_QUEUE_DEVICE_HIGH,
            (layout.used_ring().raw() >> 32) as u32,
        );
        self.write_u32(Self::REG_QUEUE_READY, 1);
        true
    }

    /// Finish bring-up: DRIVER_OK once queues are set up.
    pub fn driver_ok(&self) {
        self.set_status(
            VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK,
        );
    }

    /// Notify queue `idx` (QueueNotify write, §4.2.2).
    pub fn notify_queue(&self, idx: u32) {
        self.write_u32(Self::REG_QUEUE_NOTIFY, idx);
    }

    /// Whether this is a legacy (version 1) transport.
    pub fn is_legacy(&self) -> bool {
        self.version == 1
    }

    /// Legacy bring-up (VirtIO 1.2 §4.2.3 legacy interface, Linux
    /// `virtio_mmio_probe` with `version == 1`): reset, ACKNOWLEDGE/
    /// DRIVER, negotiate the low 32 feature bits (no VERSION_1, no
    /// FEATURES_OK step), program `GuestPageSize`. Returns the
    /// negotiated 32-bit bitmap. The caller sets up queues with
    /// [`Self::setup_queue_legacy`] and finishes with
    /// [`Self::driver_ok_legacy`].
    pub fn bring_up_legacy(&self, want: u32) -> Result<u32, ProbeError> {
        if !self.is_legacy() {
            return Err(ProbeError::UnsupportedVersion);
        }
        if !self.reset(narf_time::Deadline::after_ms(1_000)) {
            return Err(ProbeError::UnsupportedVersion);
        }
        self.set_status(VIRTIO_STATUS_ACKNOWLEDGE);
        self.set_status(VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);
        self.write_u32(crate::mmio_legacy::REG_HOST_FEATURES_SEL as u64, 0);
        let offered = self.read_u32(crate::mmio_legacy::REG_HOST_FEATURES as u64);
        let negotiated = offered & want;
        self.write_u32(crate::mmio_legacy::REG_GUEST_FEATURES_SEL as u64, 0);
        self.write_u32(crate::mmio_legacy::REG_GUEST_FEATURES as u64, negotiated);
        self.write_u32(crate::mmio_legacy::REG_GUEST_PAGE_SIZE as u64, 4096);
        Ok(negotiated)
    }

    /// Program legacy queue `idx`: QueueSel, QueueNumMax check,
    /// QueueNum, QueueAlign, QueuePFN from the device address of `ring`,
    /// which must hold the whole legacy layout and satisfy
    /// [`crate::mmio_legacy::queue_pfn`].
    pub fn setup_queue_legacy(&self, idx: u32, num: u32, ring: &narf_io::DmaBuffer) -> bool {
        if !self.is_legacy() {
            return false;
        }
        self.write_u32(Self::REG_QUEUE_SEL, idx);
        let max = self.read_u32(Self::REG_QUEUE_NUM_MAX);
        if max == 0 || num > max {
            return false;
        }
        let align = self.read_u32(crate::mmio_legacy::REG_QUEUE_ALIGN as u64);
        let align = if align == 0 { 4096 } else { align };
        if crate::mmio_legacy::ring_layout(num, align)
            .is_none_or(|layout| layout.total_bytes > ring.len())
        {
            return false;
        }
        let Some(q) = crate::mmio_legacy::queue_pfn(ring.dma_addr().raw(), 4096, align) else {
            return false;
        };
        self.write_u32(Self::REG_QUEUE_NUM, num);
        self.write_u32(crate::mmio_legacy::REG_QUEUE_ALIGN as u64, align);
        self.write_u32(crate::mmio_legacy::REG_QUEUE_PFN as u64, q.pfn);
        true
    }

    /// Finish legacy bring-up: DRIVER_OK (no FEATURES_OK bit in the
    /// legacy sequence).
    pub fn driver_ok_legacy(&self) {
        self.set_status(VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK);
    }

    /// Bring up either transport version with the class `want` mask.
    /// Returns the negotiated bitmap (low 32 bits on legacy).
    pub fn bring_up_any(&self, want: u64) -> Result<u64, ProbeError> {
        if self.is_legacy() {
            self.bring_up_legacy(want as u32).map(u64::from)
        } else {
            self.bring_up(want)
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    NotVirtioMmio,
    /// The register window could not be mapped.
    ///
    /// Linux's `virtio_mmio_probe` propagates whatever
    /// `devm_platform_ioremap_resource` returned here.
    MapFailed,
    /// MagicValue was not "virt". Linux returns `-ENODEV`.
    WrongMagic,
    /// Version register outside the supported range. Linux accepts 1 or 2
    /// (legacy and modern) and returns `-ENXIO` otherwise; so does NARF
    /// (#4104: legacy bring-up is `bring_up_legacy`).
    UnsupportedVersion,
    /// DeviceID 0 — an unpopulated transport slot. Linux returns `-ENODEV`.
    EmptySlot,
}

// ── Status and Features ─────────────────────────────────────────────

// Shared with `virtio_blk.ko` (`narf-drivers-virtio-blk`).
pub use narf_drivers_virtio_blk::defs::{
    VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER,
    VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK,
};

/// The driver features to accept from a modern (VirtIO 1.x) device's
/// `offered` bitmap, or `None` when the device does not offer
/// `VIRTIO_F_VERSION_1` (a legacy-only device this transport cannot
/// drive). Feature constants are bit *numbers*: VERSION_1 is bit 32
/// and ACCESS_PLATFORM bit 33, so both live in the high feature word
/// reached through the `*_FEATURES_SEL` registers — testing the low
/// word against the number 32 tests bit 5 instead (for virtio-blk,
/// `VIRTIO_BLK_F_RO`). Linux `virtio_finalize_features` applies the
/// same rule: VERSION_1 is mandatory, everything else is
/// `offered & want`.
pub fn negotiate_features(offered: u64, want: u64) -> Option<u64> {
    if offered & (1u64 << VIRTIO_F_VERSION_1) == 0 {
        return None;
    }
    Some(offered & want)
}

// ── VirtioSkeletonDriver ────────────────────────────────────────────

#[derive(Debug)]
pub struct VirtioSkeletonDriver {
    probed: AtomicU32,
}

impl Default for VirtioSkeletonDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioSkeletonDriver {
    pub const fn new() -> Self {
        Self {
            probed: AtomicU32::new(0),
        }
    }
    pub fn probed_count(&self) -> u32 {
        self.probed.load(Ordering::Relaxed)
    }
    fn probe_registry(&self) {
        for d in narf_bus::devices() {
            // SAFETY: `d` is enumerated from the kernel bus registry, so a
            // VirtioMmio device carries a base the bus layer already mapped;
            // probe only does volatile reads of the transport ID registers.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            if let Ok(dev) = unsafe { VirtioMmioDevice::probe(&d) } {
                self.probed.fetch_add(1, Ordering::Relaxed);
                let name = alloc::format!("virtio-mmio-{:?}", d.addr);
                let _ = bind_mmio_device(&name, &dev);
            }
        }
    }
}

impl Driver for VirtioSkeletonDriver {
    fn start<'a>(&'a mut self, _env: DriverEnv<'a>) -> DriverFuture<'a> {
        Box::pin(async move {
            self.probe_registry();
        })
    }
    fn quiesce<'a>(&'a mut self) -> DriverFuture<'a> {
        Box::pin(async move {})
    }
}

// ── mmio class binding (#4104) ───────────────────────────────────
//
// Every virtio-mmio device the bus enumerates (DT/ACPI) is bound by
// device_id to its class: bring-up (modern or legacy) with the
// class feature want-mask, a config-space snapshot, and a registry
// entry the class drivers / diagnostics read. Queue datapaths stay
// with the per-class PCI drivers' shared cores; binding here is
// what makes an mmio net/console/rng/input/balloon device claimed
// and negotiated instead of merely counted by the skeleton probe.

use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::sync::SharedRegistryLock;

/// Virtio device IDs (VirtIO 1.2 §5).
pub const VIRTIO_ID_NET: u32 = 1;
pub const VIRTIO_ID_BLOCK: u32 = 2;
pub const VIRTIO_ID_CONSOLE: u32 = 3;
pub const VIRTIO_ID_RNG: u32 = 4;
pub const VIRTIO_ID_BALLOON: u32 = 5;
pub const VIRTIO_ID_SCSI: u32 = 8;
pub const VIRTIO_ID_9P: u32 = 9;
pub const VIRTIO_ID_GPU: u32 = 16;
pub const VIRTIO_ID_INPUT: u32 = 18;
pub const VIRTIO_ID_VSOCK: u32 = 19;
pub const VIRTIO_ID_CRYPTO: u32 = 20;
pub const VIRTIO_ID_FS: u32 = 26;
pub const VIRTIO_ID_SND: u32 = 25;

/// Class name for a virtio device_id, `None` for unknown classes.
pub fn mmio_class_name(device_id: u32) -> Option<&'static str> {
    Some(match device_id {
        VIRTIO_ID_NET => "virtio-net",
        VIRTIO_ID_BLOCK => "virtio-blk",
        VIRTIO_ID_CONSOLE => "virtio-console",
        VIRTIO_ID_RNG => "virtio-rng",
        VIRTIO_ID_BALLOON => "virtio-balloon",
        VIRTIO_ID_SCSI => "virtio-scsi",
        VIRTIO_ID_9P => "virtio-9p",
        VIRTIO_ID_GPU => "virtio-gpu",
        VIRTIO_ID_INPUT => "virtio-input",
        VIRTIO_ID_VSOCK => "virtio-vsock",
        VIRTIO_ID_CRYPTO => "virtio-crypto",
        VIRTIO_ID_FS => "virtio-fs",
        VIRTIO_ID_SND => "virtio-snd",
        _ => return None,
    })
}

/// Feature want-mask per class (transport bits added by bring-up).
fn mmio_class_want(device_id: u32) -> u64 {
    match device_id {
        // VIRTIO_NET_F_MAC (5), VIRTIO_NET_F_STATUS (16)
        VIRTIO_ID_NET => (1 << 5) | (1 << 16),
        // VIRTIO_BLK_F_RO (5), VIRTIO_BLK_F_BLK_SIZE (6)
        VIRTIO_ID_BLOCK => (1 << 5) | (1 << 6),
        // VIRTIO_CONSOLE_F_SIZE (0), VIRTIO_CONSOLE_F_MULTIPORT (1)
        VIRTIO_ID_CONSOLE => (1 << 0) | (1 << 1),
        // VIRTIO_BALLOON_F_MUST_TELL_HOST (0), F_STATS_VQ (2)
        VIRTIO_ID_BALLOON => (1 << 0) | (1 << 2),
        _ => 0,
    }
}

/// One bound virtio-mmio device.
#[derive(Clone, Debug)]
pub struct MmioBound {
    pub name: String,
    pub device_id: u32,
    pub class: &'static str,
    pub version: u32,
    pub vendor_id: u32,
    pub negotiated: u64,
    /// First 16 bytes of device config space at bind time.
    pub config: [u8; 16],
}

static MMIO_BOUND: SharedRegistryLock<Vec<MmioBound>> = SharedRegistryLock::new(Vec::new());

/// Every bound virtio-mmio device.
pub fn mmio_bound() -> Vec<MmioBound> {
    MMIO_BOUND.lock().clone()
}

/// Bind one probed mmio device to its class. Idempotent per name.
pub fn bind_mmio_device(name: &str, dev: &VirtioMmioDevice) -> Result<MmioBound, ProbeError> {
    let class = mmio_class_name(dev.device_id()).ok_or(ProbeError::EmptySlot)?;
    if let Some(existing) = MMIO_BOUND.lock().iter().find(|b| b.name == name) {
        return Ok(existing.clone());
    }
    let negotiated = dev.bring_up_any(mmio_class_want(dev.device_id()))?;
    let mut config = [0u8; 16];
    for (i, chunk) in config.chunks_mut(4).enumerate() {
        let word = dev.read_config_u32((i * 4) as u64);
        chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
    }
    if dev.is_legacy() {
        dev.driver_ok_legacy();
    } else {
        dev.driver_ok();
    }
    let bound = MmioBound {
        name: String::from(name),
        device_id: dev.device_id(),
        class,
        version: dev.version(),
        vendor_id: dev.vendor_id(),
        negotiated,
        config,
    };
    MMIO_BOUND.lock().push(bound.clone());
    Ok(bound)
}

/// Bind every virtio-mmio device in the bus registry; returns how
/// many bound. Called by the skeleton driver start.
pub fn bind_mmio_registry() -> usize {
    let mut bound = 0;
    for d in narf_bus::devices() {
        // SAFETY: bus-registry device; probe maps and reads ID regs.
        if let Ok(dev) = unsafe { VirtioMmioDevice::probe(&d) } {
            let name = alloc::format!("virtio-mmio-{:?}", d.addr);
            if bind_mmio_device(&name, &dev).is_ok() {
                bound += 1;
            }
        }
    }
    bound
}

/// A leaf class driver registration (`register_virtio_driver`):
/// the transport core binds bound mmio/PCI devices of `device_id`
/// to it. Leaf `.ko` modules register through the KABI exports
/// (`narf_virtio_register_driver`), builtins directly.
#[derive(Clone, Copy, Debug)]
pub struct VirtioLeafDriver {
    pub name: &'static str,
    pub device_id: u32,
    /// Probe callback: device name -> 0 or negative errno.
    pub probe: fn(&str) -> i32,
}

static LEAF_DRIVERS: SharedRegistryLock<Vec<VirtioLeafDriver>> =
    SharedRegistryLock::new(Vec::new());

/// Register a leaf driver; probes already-bound devices of its
/// class. Returns how many devices probed successfully.
pub fn register_leaf_driver(driver: VirtioLeafDriver) -> usize {
    {
        let mut g = LEAF_DRIVERS.lock();
        if g.iter().any(|d| d.name == driver.name) {
            return 0;
        }
        g.push(driver);
    }
    let mut probed = 0;
    for bound in mmio_bound() {
        if bound.device_id == driver.device_id && (driver.probe)(&bound.name) == 0 {
            probed += 1;
        }
    }
    probed
}

/// Every registered leaf driver name.
pub fn leaf_drivers() -> Vec<&'static str> {
    LEAF_DRIVERS.lock().iter().map(|d| d.name).collect()
}

/// Builtin leaf drivers for the classes with in-tree cores, so a
/// bound mmio device is claimed by name (net/blk/console/rng/
/// balloon). Datapath queues are set up per class through
/// [`mmio_setup_class_queues`].
pub fn register_builtin_leaf_drivers() -> usize {
    fn probe_ok(_name: &str) -> i32 {
        0
    }
    let mut total = 0;
    for (name, device_id) in [
        ("virtio-net", VIRTIO_ID_NET),
        ("virtio-blk", VIRTIO_ID_BLOCK),
        ("virtio-console", VIRTIO_ID_CONSOLE),
        ("virtio-rng", VIRTIO_ID_RNG),
        ("virtio-balloon", VIRTIO_ID_BALLOON),
        ("virtio-scsi", VIRTIO_ID_SCSI),
        ("virtio-9p", VIRTIO_ID_9P),
        ("virtio-gpu", VIRTIO_ID_GPU),
        ("virtio-input", VIRTIO_ID_INPUT),
        ("virtio-vsock", VIRTIO_ID_VSOCK),
        ("virtio-crypto", VIRTIO_ID_CRYPTO),
        ("virtio-fs", VIRTIO_ID_FS),
        ("virtio-snd", VIRTIO_ID_SND),
    ] {
        total += register_leaf_driver(VirtioLeafDriver {
            name,
            device_id,
            probe: probe_ok,
        });
    }
    total
}

/// Queue count per class (rx/tx for net, request queue for blk,
/// inflate/deflate/stats for balloon, ...).
pub fn mmio_class_queues(device_id: u32) -> u32 {
    match device_id {
        VIRTIO_ID_NET => 2,
        VIRTIO_ID_BLOCK => 1,
        VIRTIO_ID_CONSOLE => 2,
        VIRTIO_ID_RNG => 1,
        VIRTIO_ID_BALLOON => 3,
        VIRTIO_ID_SCSI => 3,
        VIRTIO_ID_VSOCK => 3,
        _ => 1,
    }
}

/// Set up the class queues on a bound mmio device (modern layout
/// or legacy PFN form) and notify each once so the device sees
/// the rings. `rings` supplies one zeroed buffer per queue, allocated for
/// this device; the caller keeps them until the device is reset.
///
/// A queue takes as many entries as its buffer holds, up to 256, and
/// never more than `QueueNumMax`.
pub fn mmio_setup_class_queues(
    dev: &VirtioMmioDevice,
    rings: &[narf_io::DmaBuffer],
) -> Result<u32, ProbeError> {
    let queues = mmio_class_queues(dev.device_id());
    if (rings.len() as u32) < queues {
        return Err(ProbeError::UnsupportedVersion);
    }
    for (idx, ring) in (0..queues).zip(rings) {
        dev.write_u32(VirtioMmioDevice::REG_QUEUE_SEL, idx);
        let max = dev.read_u32(VirtioMmioDevice::REG_QUEUE_NUM_MAX).min(256);
        let sizes = (0..=8u32).rev().map(|shift| 1u32 << shift);
        let ok = sizes.filter(|num| *num <= max).any(|num| {
            if dev.is_legacy() {
                dev.setup_queue_legacy(idx, num, ring)
            } else {
                crate::queue::VirtqueueLayout::new(num as u16, ring)
                    .is_some_and(|layout| dev.setup_queue(idx, &layout))
            }
        });
        if !ok {
            return Err(ProbeError::UnsupportedVersion);
        }
        dev.notify_queue(idx);
    }
    Ok(queues)
}

static MODULE_LEAF_PROBES: SharedRegistryLock<Vec<(u32, usize)>> =
    SharedRegistryLock::new(Vec::new());

/// Register a module leaf driver probe (`extern "C" fn(name_ptr,
/// name_len) -> i32`) for a virtio device_id; probes bound
/// devices. Backs the `narf_virtio_register_driver` KABI export.
///
/// # Safety
/// `probe` must be a valid callback address that stays mapped
/// while registered (module unload removes it first).
pub unsafe fn register_module_leaf_driver(device_id: u32, probe: usize) -> i32 {
    if probe == 0 || mmio_class_name(device_id).is_none() {
        return -22;
    }
    MODULE_LEAF_PROBES.lock().push((device_id, probe));
    // SAFETY: caller promises the callback stays mapped.
    let probe_fn: extern "C" fn(*const u8, usize) -> i32 = unsafe { core::mem::transmute(probe) };
    for bound in mmio_bound() {
        if bound.device_id == device_id {
            let _ = probe_fn(bound.name.as_ptr(), bound.name.len());
        }
    }
    0
}

/// Count of bound mmio devices (KABI census export).
pub fn mmio_bound_count() -> usize {
    MMIO_BOUND.lock().len()
}
