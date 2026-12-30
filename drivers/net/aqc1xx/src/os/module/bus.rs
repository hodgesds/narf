// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! `narf_bus`, `narf_io`, `narf_driver_runtime`, `narf_interrupts`,
//! `narf_power`, `narf_drivers` and the platform-table crates for the
//! module build: the PCI function behind the probe's device token.
//!
//! A [`narf_bus::BusDevice`] carries its token, and a
//! [`narf_capabilities::Cap`] *is* the token: the kernel checks the
//! module's authority over the device at every KABI call instead (and
//! device teardown revokes the token), so the capability is not a separate
//! object here.

#![allow(clippy::result_unit_err)]

/// `narf_capabilities`: the device authority as the probe token.
pub mod narf_capabilities {
    use core::marker::PhantomData;

    /// `Write`.
    #[derive(Copy, Clone, Debug)]
    pub struct Write;

    /// `Cap<T, R>`: the probe's device token.
    pub struct Cap<T, R> {
        pub(crate) token: u64,
        _k: PhantomData<(fn() -> T, R)>,
    }

    impl<T, R> Cap<T, R> {
        pub(crate) const fn device(token: u64) -> Self {
            Self {
                token,
                _k: PhantomData,
            }
        }
    }

    impl<T, R> Clone for Cap<T, R> {
        fn clone(&self) -> Self {
            *self
        }
    }
    impl<T, R> Copy for Cap<T, R> {}

    impl<T, R> core::fmt::Debug for Cap<T, R> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Cap").field("token", &self.token).finish()
        }
    }
}

/// `narf_io`: coherent DMA buffers and the device's DMA facts.
pub mod narf_io {
    use super::super::ffi;
    use super::super::rt;
    use super::narf_lib_id::DomainId;

    /// Why an allocation failed.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct IoError;

    /// `DmaAddr`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct DmaAddr(u64);

    impl DmaAddr {
        pub const fn raw(self) -> u64 {
            self.0
        }
    }

    /// A coherent DMA buffer the module's CPU code may dereference
    /// (`narf_dma_alloc_mapped`): its CPU mapping, device address and
    /// length. Dropping it returns it to the [`cache`] of its size class,
    /// or frees it (`narf_dma_free`).
    ///
    /// The buffer of an owned frame the stack handed over
    /// (`super::super::data`, `narf_netif_set_tx_frame_callback`) is a
    /// kernel buffer named by its frame handle: dropping it ends the frame
    /// (`narf_txf_free`), and [`pool::DmaPool::release`] recycles it into
    /// the kernel pool it came from (`narf_txf_recycle`).
    #[derive(Debug)]
    pub struct DmaBuffer {
        dev: u64,
        handle: u64,
        cpu: usize,
        bus: u64,
        len: usize,
        /// The allocation's size class (its reserved length).
        class: usize,
        /// `handle` is a kernel frame handle of device `dev`.
        kernel: bool,
    }

    /// Freed buffers kept for reuse, by device and size class.
    ///
    /// A module DMA handle is never reused within its device context (a
    /// stale handle must not alias a later buffer), so a free-then-allocate
    /// pattern — one copy buffer per transmitted frame, `aq_tx_copy` — would
    /// grow the context's handle table per packet. Buffers of the classes
    /// below are recycled instead (zeroed on reuse, as a fresh allocation
    /// is); each class keeps at most [`cache::BYTES`] bytes.
    mod cache {
        use alloc::vec::Vec;

        use narf_module_rt::sync::SpinLock;

        /// Size classes: 256 B .. 64 KiB, powers of two.
        pub const MIN: usize = 256;
        pub const MAX: usize = 64 * 1024;
        /// Bytes cached per class.
        pub const BYTES: usize = 1024 * 1024;

        /// `(dev, handle, cpu, bus, class)`.
        pub type Entry = (u64, u64, usize, u64, usize);

        static FREE: SpinLock<Vec<Entry>> = SpinLock::new(Vec::new());

        /// The class `len` rounds up to, `None` above [`MAX`].
        pub fn class(len: usize) -> Option<usize> {
            (len <= MAX).then(|| len.max(MIN).next_power_of_two())
        }

        pub fn take(dev: u64, class: usize) -> Option<Entry> {
            let mut g = FREE.lock();
            let i = g.iter().position(|e| e.0 == dev && e.4 == class)?;
            Some(g.swap_remove(i))
        }

        pub fn take_any() -> Option<Entry> {
            FREE.lock().pop()
        }

        pub fn take_dev(dev: u64) -> Option<Entry> {
            let mut g = FREE.lock();
            let i = g.iter().position(|e| e.0 == dev)?;
            Some(g.swap_remove(i))
        }

        /// Keep `e` unless its class is full; `false` = the caller frees it.
        pub fn put(e: Entry) -> bool {
            let mut g = FREE.lock();
            let held = g.iter().filter(|x| x.0 == e.0 && x.4 == e.4).count();
            if (held + 1) * e.4 > BYTES {
                return false;
            }
            g.push(e);
            true
        }
    }

    // SAFETY: the buffer is plain coherent memory owned by this handle; the
    // driver serialises access to it as it does built in.
    unsafe impl Send for DmaBuffer {}
    // SAFETY: as above.
    unsafe impl Sync for DmaBuffer {}

    impl DmaBuffer {
        pub fn dma_addr(&self) -> DmaAddr {
            DmaAddr(self.bus)
        }
        pub fn dma_addr_at(&self, offset: u64) -> DmaAddr {
            DmaAddr(self.bus + offset.min(self.len as u64))
        }
        pub fn cpu_ptr<T>(&self) -> *const T {
            self.cpu as *const T
        }
        pub fn cpu_mut_ptr<T>(&self) -> *mut T {
            self.cpu as *mut T
        }
        pub fn cpu_ptr_at<T>(&self, offset: u64) -> *const T {
            (self.cpu + offset.min(self.len as u64) as usize) as *const T
        }
        pub fn cpu_mut_ptr_at<T>(&self, offset: u64) -> *mut T {
            (self.cpu + offset.min(self.len as u64) as usize) as *mut T
        }
        pub fn len(&self) -> usize {
            self.len
        }
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }
        pub fn as_slice(&self) -> &[u8] {
            // SAFETY: the mapping covers `len` bytes for the handle's life.
            unsafe { core::slice::from_raw_parts(self.cpu as *const u8, self.len) }
        }
        pub fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: as `as_slice`; `&mut self` makes the view exclusive.
            unsafe { core::slice::from_raw_parts_mut(self.cpu as *mut u8, self.len) }
        }

        /// The buffer of kernel frame `handle` of device `dev`: `len` bytes
        /// at CPU address `cpu`, device address `bus` (the frame record).
        pub(crate) fn kernel_frame(
            dev: u64,
            handle: u64,
            cpu: usize,
            bus: u64,
            len: usize,
        ) -> Self {
            Self {
                dev,
                handle,
                cpu,
                bus,
                len,
                class: 0,
                kernel: true,
            }
        }

        /// The module DMA buffer `(device, handle)` behind this buffer (not a
        /// kernel frame's), e.g. for the kernel to take it
        /// (`narf_netif_ring_rx_dma`; on success the buffer must be
        /// forgotten, not dropped).
        pub(crate) fn module_handle(&self) -> Option<(u64, u64)> {
            (!self.kernel).then_some((self.dev, self.handle))
        }

        /// The kernel frame `(dev, handle)` behind this buffer, given up
        /// without ending the frame (the kernel takes it back); `None` for
        /// a module allocation, which is dropped.
        pub(crate) fn into_kernel_frame(self) -> Option<(u64, u64)> {
            if !self.kernel {
                drop(self);
                return None;
            }
            let this = core::mem::ManuallyDrop::new(self);
            Some((this.dev, this.handle))
        }
    }

    impl Drop for DmaBuffer {
        fn drop(&mut self) {
            if self.kernel {
                // SAFETY: the frame handle the kernel handed this buffer
                // with; nothing reads the buffer after this.
                let _ = unsafe { super::super::data_ffi::narf_txf_free(self.dev, self.handle) };
                return;
            }
            let class = cache::class(self.class).filter(|&c| c == self.class);
            if class.is_some()
                && cache::put((self.dev, self.handle, self.cpu, self.bus, self.class))
            {
                return;
            }
            // SAFETY: the handle came from `narf_dma_alloc_mapped` on `dev`
            // and nothing uses the mapping after this.
            let _ = unsafe { ffi::narf_dma_free(self.dev, self.handle) };
        }
    }

    /// `alloc_coherent(len, domain)`: zeroed, below 2^64, charged to the
    /// module's unambiguous DMA device (see `rt::dma_token`; refused when
    /// more than one function is bound, never charged to the first
    /// probed function on another function's behalf); small sizes come
    /// from the [`cache`].
    pub fn alloc_coherent(len: usize, _domain: DomainId) -> Result<DmaBuffer, IoError> {
        let dev = rt::dma_token();
        if dev == 0 || len == 0 {
            return Err(IoError);
        }
        let class = cache::class(len);
        if let Some((dev, handle, cpu, bus, class)) = class.and_then(|c| cache::take(dev, c)) {
            // SAFETY: a cached buffer of `class >= len` bytes nobody holds.
            unsafe { core::ptr::write_bytes(cpu as *mut u8, 0, class) };
            return Ok(DmaBuffer {
                dev,
                handle,
                cpu,
                bus,
                len,
                class,
                kernel: false,
            });
        }
        let want = class.unwrap_or(len);
        let (mut cpu, mut bus, mut rlen) = (0usize, 0u64, 0usize);
        // SAFETY: three live outputs; the KABI validates the token.
        let handle =
            unsafe { ffi::narf_dma_alloc_mapped(dev, want, 64, &mut cpu, &mut bus, &mut rlen) };
        if handle == 0 || cpu == 0 || rlen < len {
            return Err(IoError);
        }
        Ok(DmaBuffer {
            dev,
            handle,
            cpu,
            bus,
            len,
            // A class buffer is recycled only while the kernel reserved the
            // whole class (`rlen >= want`).
            class: if rlen >= want { want } else { rlen },
            kernel: false,
        })
    }

    /// `dma_alloc_coherent(dev, len)`: below the device's coherent mask
    /// (32..=64 bits), charged to the device's own context.
    pub fn dma_alloc_coherent(
        dev: &DmaDevice,
        len: usize,
        _domain: DomainId,
    ) -> Result<DmaBuffer, IoError> {
        let bits = 64 - dev.mask.leading_zeros();
        if bits < 32 {
            return Err(IoError);
        }
        if bits == 64 && dev.token == 0 {
            return alloc_coherent(len, DomainId::DRIVER_0);
        }
        let token = if dev.token != 0 {
            dev.token
        } else {
            rt::dma_token()
        };
        if token == 0 || len == 0 {
            return Err(IoError);
        }
        let (mut cpu, mut bus, mut rlen) = (0usize, 0u64, 0usize);
        // SAFETY: three live outputs; the KABI validates the token.
        let handle =
            unsafe { ffi::narf_dma_alloc_mapped(token, len, bits, &mut cpu, &mut bus, &mut rlen) };
        if handle == 0 || cpu == 0 || rlen < len {
            return Err(IoError);
        }
        Ok(DmaBuffer {
            dev: token,
            handle,
            cpu,
            bus,
            len,
            // Ring memory is not recycled through the size-class cache.
            class: 0,
            kernel: false,
        })
    }

    /// Device remove: free this device's cached buffers (the cache
    /// must not retain a removed function's DMA until module exit;
    /// other devices' entries stay).
    pub(crate) fn drain_cache_dev(dev: u64) {
        while let Some((dev, handle, ..)) = cache::take_dev(dev) {
            // SAFETY: a cached handle nobody holds.
            let _ = unsafe { ffi::narf_dma_free(dev, handle) };
        }
    }

    /// Module exit: free the cached buffers of every device.
    pub(crate) fn drain_cache() {
        while let Some((dev, handle, ..)) = cache::take_any() {
            // SAFETY: a cached handle nobody holds.
            let _ = unsafe { ffi::narf_dma_free(dev, handle) };
        }
    }

    /// `narf_io::pool`: per-queue pools of coherent TX buffers, kernel
    /// pools the stack builds frames in (`narf_txpool_create`).
    pub mod pool {
        use super::super::super::data_ffi as ffi;
        use super::super::narf_lib_id::DomainId;
        use super::DmaBuffer;

        /// `DmaPool`: a kernel `narf_io::pool::DmaPool` of up to `capacity`
        /// buffers of `buf_len` bytes in the module's domain, by handle.
        ///
        /// Built in and here alike, a queue's pool is handed to the stack
        /// (`enable_zero_copy_tx_context`), which builds TCP / UDP frames
        /// in its buffers and sends them owned; the clean gives a frame's
        /// buffer back with [`Self::release`]. The module never takes a
        /// buffer itself: the stack copies a lent frame into the pool
        /// (`try_xmit_copy`) before the module sees it, so
        /// [`Self::try_acquire`] / [`Self::acquire`] have nothing to hand
        /// out.
        #[derive(Debug)]
        pub struct DmaPool {
            handle: u64,
            buf_len: usize,
        }

        impl DmaPool {
            /// Unscoped pool: 0 handle (an empty pool nothing can use)
            /// when the kernel refused the sizes or the module's domain,
            /// and always under per-domain IOMMU translation, where no
            /// requester means no usable pool. Prefer [`Self::new_for`].
            pub fn new(buf_len: usize, _domain: DomainId, capacity: usize) -> Self {
                // SAFETY: plain values.
                let handle = unsafe { ffi::narf_txpool_create(buf_len, capacity) };
                Self { handle, buf_len }
            }
            /// Retain the actual requester token for kernel-owned TX pages.
            pub fn new_for(
                dev: super::DmaDevice,
                buf_len: usize,
                domain: DomainId,
                capacity: usize,
            ) -> Self {
                let _ = domain;
                // SAFETY: plain values; the kernel validates the device
                // token, effective CPU domain and bounded pool geometry.
                let handle = unsafe { ffi::narf_txpool_create_for(dev.token, buf_len, capacity) };
                Self { handle, buf_len }
            }
            /// The kernel pool's handle (`narf_netif_set_tx_pools`).
            pub(crate) fn handle(&self) -> u64 {
                self.handle
            }
            fn op(&self, op: u32, arg: u64) -> usize {
                if self.handle == 0 {
                    return 0;
                }
                // SAFETY: plain values; the kernel checks the handle.
                let r = unsafe { ffi::narf_txpool_op(self.handle, op, arg) };
                usize::try_from(r).unwrap_or(0)
            }
            pub fn buf_len(&self) -> usize {
                self.buf_len
            }
            pub fn available(&self) -> usize {
                self.op(ffi::POOL_AVAILABLE, 0)
            }
            /// Pre-allocate up to `n` buffers (`DmaPool::prefill`).
            pub fn prefill(&self, n: usize) -> usize {
                self.op(ffi::POOL_PREFILL, n as u64)
            }
            /// None: see the type docs.
            pub fn try_acquire(&self) -> Option<DmaBuffer> {
                None
            }
            /// None: see the type docs.
            pub fn acquire(&self) -> Option<DmaBuffer> {
                None
            }
            /// A sent frame's buffer back to the pool (`DmaPool::release`:
            /// a buffer shorter than the pool's is freed); a module
            /// allocation is just freed.
            pub fn release(&self, buf: DmaBuffer) {
                if let Some((dev, frame)) = buf.into_kernel_frame() {
                    // SAFETY: the frame handle the buffer carried; the
                    // kernel ends the frame either way.
                    let r = unsafe { ffi::narf_txf_recycle(dev, frame, self.handle) };
                    if r != 0 {
                        // SAFETY: as above (a foreign pool: the frame ends).
                        let _ = unsafe { ffi::narf_txf_free(dev, frame) };
                    }
                }
            }
        }

        impl Drop for DmaPool {
            fn drop(&mut self) {
                if self.handle != 0 {
                    // SAFETY: the pool's own handle, released once.
                    let _ = unsafe { ffi::narf_txpool_release(self.handle) };
                }
            }
        }
    }

    /// `DMA_BIT_MASK(n)`.
    pub const fn dma_bit_mask(n: u32) -> u64 {
        if n >= 64 {
            u64::MAX
        } else {
            (1u64 << n) - 1
        }
    }

    /// The device's DMA facts (`dev->coherent_dma_mask`) and, for a probed
    /// function, its token, which `dma_alloc_coherent` charges.
    #[derive(Clone, Debug)]
    pub struct DmaDevice {
        mask: u64,
        token: u64,
    }

    impl DmaDevice {
        pub const fn coherent() -> Self {
            Self {
                mask: u64::MAX,
                token: 0,
            }
        }
        /// The DMA facts of the function behind `token`.
        pub(crate) const fn for_token(token: u64) -> Self {
            Self {
                mask: u64::MAX,
                token,
            }
        }
        pub fn coherent_dma_mask(&self) -> u64 {
            self.mask
        }
        /// `dma_set_mask_and_coherent`: the module's buffers satisfy any
        /// mask of 32 bits or more.
        pub fn dma_set_mask_and_coherent(&mut self, mask: u64) -> Result<(), IoError> {
            if mask < dma_bit_mask(32) {
                return Err(IoError);
            }
            self.mask = mask;
            Ok(())
        }
    }
}

/// `narf_lib::id` (shared with `sched.rs`'s `narf_lib`).
pub(crate) mod narf_lib_id {
    pub use super::super::sched::narf_lib::id::DomainId;
}

/// `narf_bus`: the PCI function, its BARs, interrupts and registration.
pub mod narf_bus {
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::super::ffi;
    use super::super::rt;
    use super::narf_capabilities::{Cap, Write};

    pub use super::narf_io::DmaDevice;

    /// `BusDeviceCap`.
    #[derive(Copy, Clone, Debug)]
    pub struct BusDeviceCap;

    /// `PcieAddr`.
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct PcieAddr {
        pub segment: u16,
        pub bus: u8,
        pub device: u8,
        pub function: u8,
    }

    /// As the kernel's: `ssss:bb:dd.f` (`ETHTOOL_GDRVINFO`'s bus info).
    impl core::fmt::Debug for PcieAddr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(
                f,
                "{:04x}:{:02x}:{:02x}.{}",
                self.segment, self.bus, self.device, self.function
            )
        }
    }

    /// `BusAddr`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum BusAddr {
        Pcie(PcieAddr),
    }

    /// `DeviceId`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct DeviceId {
        pub vendor: u16,
        pub device: u16,
        pub class: u32,
        pub subsystem_vendor: u16,
        pub subsystem_id: u16,
    }

    /// `BusKind`. `Other` is never built (a module PCI token is PCI).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum BusKind {
        Pcie { addr: PcieAddr, token: u64 },
        Other,
    }

    /// `BusDevice`: the probe token's PCI function
    /// (`narf_pci_identity`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct BusDevice {
        pub addr: BusAddr,
        pub id: DeviceId,
        pub kind: BusKind,
        /// The probe's device token.
        pub token: u64,
        /// `pdev->revision`.
        pub revision: u8,
    }

    impl BusDevice {
        /// The function behind a probe token.
        pub fn from_token(token: u64) -> Result<Self, i32> {
            let mut id = [0u8; 16];
            // SAFETY: a live 16-byte record; the KABI validates the token.
            ffi::rc(unsafe { ffi::narf_pci_identity(token, id.as_mut_ptr(), id.len()) })?;
            let le16 = |o: usize| u16::from_le_bytes([id[o], id[o + 1]]);
            let addr = PcieAddr {
                segment: le16(12),
                bus: id[14],
                device: id[15] >> 3,
                function: id[15] & 7,
            };
            Ok(Self {
                addr: BusAddr::Pcie(addr),
                id: DeviceId {
                    vendor: le16(0),
                    device: le16(2),
                    class: u32::from_le_bytes([id[9], id[10], id[11], 0]),
                    subsystem_vendor: le16(4),
                    subsystem_id: le16(6),
                },
                kind: BusKind::Pcie { addr, token },
                token,
                revision: id[8],
            })
            .inspect(|_| {
                super::super::ctl_pci::note_device(addr.segment, addr.bus, id[15], token);
            })
        }
    }

    /// `ProbeError`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ProbeError {
        NoMemory,
        BadDevice,
        NotForThisDriver,
    }

    /// `SystemState`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum SystemState {
        Restart,
        Halt,
        PowerOff,
    }

    /// `MatchKind`.
    #[derive(Copy, Clone, Debug)]
    pub enum MatchKind {
        VendorDevice { vendor: u16, device: u16 },
    }

    /// The probe the PCI table entries call.
    pub type ProbeFn = fn(BusDevice, Cap<BusDeviceCap, Write>) -> Result<(), ProbeError>;

    /// `PciMatch`.
    #[derive(Copy, Clone)]
    pub struct PciMatch {
        pub name: &'static str,
        pub kind: MatchKind,
        pub probe: ProbeFn,
    }

    /// `register_pci_driver`: the module registers its ids itself
    /// (`module_probe.rs`, error-checked so a refused row fails init), so
    /// the driver's table walk is not used in the module build.
    pub fn register_pci_driver(_m: PciMatch) {}

    /// The remove and shutdown callbacks. The KABI has no PCI remove
    /// upcall: module exit removes every function (`module_probe.rs`). The
    /// shutdown upcall is registered per probed function there
    /// (`narf_pci_register_shutdown`, which runs `aq_pci_shutdown`), so the
    /// driver's table walk does not register one here.
    pub fn register_pci_remove(_name: &str, _f: fn(BusDevice, Cap<BusDeviceCap, Write>)) {}
    pub fn register_pci_shutdown(
        _name: &str,
        _f: fn(BusDevice, Cap<BusDeviceCap, Write>, SystemState),
    ) {
    }

    /// `boot_dtb`: the kernel holds the firmware Devicetree and answers
    /// for the probed function (`narf_pci_of_node_props`,
    /// `narf_pci_intx_route`); without one those answer `-ENODEV`.
    pub fn boot_dtb() -> Option<DtbPhys> {
        Some(DtbPhys(0))
    }

    /// The DTB's physical address (not visible to a module: 0).
    #[derive(Copy, Clone, Debug)]
    pub struct DtbPhys(u64);

    impl DtbPhys {
        pub fn raw(self) -> u64 {
            self.0
        }
    }

    // ── BARs ─────────────────────────────────────────────────────────

    /// `BarKind`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum BarKind {
        Mem32,
        Mem64,
        Io,
    }

    /// A BAR's physical base as `read_bar` reports it.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct BarPhys(u64);

    impl BarPhys {
        pub fn as_u64(self) -> u64 {
            self.0
        }
    }

    /// `read_bar`'s record.
    #[derive(Copy, Clone, Debug)]
    pub struct Bar {
        pub kind: BarKind,
        pub phys: BarPhys,
        pub size: u64,
    }

    struct MappedBar {
        token: u64,
        idx: u8,
        handle: u64,
        len: u64,
    }

    static BARS: narf_module_rt::sync::SpinLock<Vec<MappedBar>> =
        narf_module_rt::sync::SpinLock::new(Vec::new());

    fn mapped(device: &BusDevice, idx: u8) -> Option<(u64, u64)> {
        if let Some(b) = BARS
            .lock()
            .iter()
            .find(|b| b.token == device.token && b.idx == idx)
        {
            return Some((b.handle, b.len));
        }
        // SAFETY: the KABI sizes and maps the BAR of this module's device
        // (Device attributes: these are control registers).
        let handle = unsafe { ffi::narf_bar_map_control(device.token, idx) };
        if handle == 0 {
            return None;
        }
        let mut len = 0u64;
        // SAFETY: a live output.
        if unsafe { ffi::narf_bar_len(device.token, handle, &mut len) } != 0 {
            return None;
        }
        BARS.lock().push(MappedBar {
            token: device.token,
            idx,
            handle,
            len,
        });
        Some((handle, len))
    }

    /// `read_bar`: the KABI maps only memory BARs, so a BAR it maps is a
    /// programmed MEM BAR (its base is not reported; `phys` is non-zero),
    /// and an I/O or unimplemented BAR is an error.
    ///
    /// # Safety
    /// As built in: the caller owns the function's BARs.
    pub unsafe fn read_bar(device: &BusDevice, idx: u8) -> Result<Bar, ()> {
        let (_, len) = mapped(device, idx).ok_or(())?;
        Ok(Bar {
            kind: BarKind::Mem64,
            phys: BarPhys(1),
            size: len,
        })
    }

    /// `map_bar`.
    ///
    /// # Safety
    /// As built in: the caller owns the function's BARs.
    pub unsafe fn map_bar(device: &BusDevice, idx: u8) -> Result<MmioRegion, ()> {
        let (bar, len) = mapped(device, idx).ok_or(())?;
        Ok(MmioRegion {
            dev: device.token,
            bar,
            len,
            failed: AtomicBool::new(false),
        })
    }

    /// `MmioRegion`: a BAR through `narf_mmio_*` (bounds-checked by the
    /// kernel). A failed access reads all-ones, which Atlantic's
    /// `aq_hw_read_reg` treats as a possible unplug.
    #[derive(Debug)]
    pub struct MmioRegion {
        dev: u64,
        bar: u64,
        len: u64,
        failed: AtomicBool,
    }

    impl MmioRegion {
        /// # Safety
        /// `off` names a 32-bit register.
        pub unsafe fn read32(&self, off: u64) -> u32 {
            let mut v = u32::MAX;
            // SAFETY: a live output; the KABI bounds-checks the offset.
            if unsafe { ffi::narf_mmio_read32(self.dev, self.bar, off, &mut v) } != 0 {
                self.failed.store(true, Ordering::Release);
                return u32::MAX;
            }
            v
        }

        /// # Safety
        /// `off` names a writable 32-bit register.
        pub unsafe fn write32(&self, off: u64, value: u32) {
            // SAFETY: the KABI bounds-checks the offset.
            if unsafe { ffi::narf_mmio_write32(self.dev, self.bar, off, value) } != 0 {
                self.failed.store(true, Ordering::Release);
            }
        }

        /// A 64-bit register as one access (`readq`, `narf_mmio_read64`).
        ///
        /// # Safety
        /// `off` names a 64-bit register.
        pub unsafe fn read64(&self, off: u64) -> u64 {
            match super::super::ctl_pci::mmio_read64(self.dev, self.bar, off) {
                Some(v) => v,
                None => {
                    self.failed.store(true, Ordering::Release);
                    u64::MAX
                }
            }
        }

        /// A 64-bit register write as one access (`writeq`,
        /// `narf_mmio_write64`).
        ///
        /// # Safety
        /// `off` names a writable 64-bit register.
        pub unsafe fn write64(&self, off: u64, value: u64) {
            if !super::super::ctl_pci::mmio_write64(self.dev, self.bar, off, value) {
                self.failed.store(true, Ordering::Release);
            }
        }

        pub fn len(&self) -> u64 {
            self.len
        }

        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        /// Whether any access failed (stale token, unmapped BAR).
        pub fn failed(&self) -> bool {
            self.failed.load(Ordering::Acquire)
        }
    }

    // ── MSI-X ────────────────────────────────────────────────────────

    /// `enable_msix`: retain the function's MSI-X capability
    /// (`narf_msix_enable`).
    pub fn enable_msix(
        cap: &Cap<BusDeviceCap, Write>,
        _device: &BusDevice,
    ) -> Result<MsixTable, i32> {
        // SAFETY: the KABI validates the token.
        ffi::rc(unsafe { ffi::narf_msix_enable(cap.token) })?;
        Ok(MsixTable {
            dev: cap.token,
            exhausted: false,
        })
    }

    /// `MsixTable`. Each `activate_vector` is one `narf_msix_claim`: the
    /// kernel allocates the vector, activates the next table entry (its
    /// interrupt core places it) and enables MSI-X. The table's size is
    /// not reported; a claim past it fails, which ends
    /// `pci_enable_msix_range`'s loop as an allocation failure does built
    /// in.
    #[derive(Debug)]
    pub struct MsixTable {
        dev: u64,
        exhausted: bool,
    }

    impl MsixTable {
        /// `pci_msix_vec_count`: the MSI-X maximum (the claims find the
        /// real one).
        pub fn size(&self) -> u16 {
            2048
        }

        /// A free entry, until a claim failed.
        pub fn alloc_vector(&mut self) -> Option<()> {
            (!self.exhausted).then_some(())
        }

        /// Activate entry `_entry` for vector id `v` (claims run in entry
        /// order) and attach the module's interrupt callback. The kernel
        /// places the vector; the module build passes no affinity.
        ///
        /// # Safety
        /// As built in: the probe owns the function's MSI-X table.
        pub unsafe fn activate_vector(
            &mut self,
            _entry: u16,
            v: u8,
            _affinity: Option<&super::narf_interrupts::affinity::IrqAffinityDesc>,
        ) -> Result<(), i32> {
            let mut kvec = 0u16;
            // SAFETY: a live output; the KABI validates the token.
            if let Err(e) = ffi::rc(unsafe { ffi::narf_msix_claim(self.dev, &mut kvec) }) {
                self.exhausted = true;
                return Err(e);
            }
            rt::vec_bind(v, self.dev, kvec)
        }

        /// The claims already enabled MSI-X.
        ///
        /// # Safety
        /// As built in.
        pub unsafe fn enable(&mut self) -> Result<(), i32> {
            Ok(())
        }

        /// The KABI keeps MSI-X on until device teardown; the vector ids
        /// are released by `vector::free`.
        ///
        /// # Safety
        /// As built in.
        pub unsafe fn disable(&mut self) {}
    }

    /// `narf_bus::msi`: plain MSI through `narf_msi_enable`.
    pub mod msi {
        use super::super::super::ffi;
        use super::super::super::rt;
        use super::super::narf_capabilities::{Cap, Write};
        use super::{BusDevice, BusDeviceCap};

        /// `MsiConfig`: a probe (`granted == 0`) or a granted block.
        #[derive(Debug)]
        pub struct MsiConfig {
            dev: u64,
            granted: u16,
            base_kvec: u16,
        }

        impl MsiConfig {
            /// `pci_msi_vec_count`: not reported by the KABI; the MSI
            /// maximum (the grant below finds the real one).
            pub fn vectors_supported(&self) -> u16 {
                32
            }

            pub fn vectors_enabled(&self) -> u16 {
                self.granted
            }
        }

        /// `enable_msi(.., 1)` is the capability probe; a larger request
        /// asks `narf_msi_enable` for the largest power of two up to `want`
        /// and halves on `-ENOSPC`, as `__pci_enable_msi_range` retries
        /// with what `msi_capability_init` offers.
        pub fn enable_msi(
            cap: &Cap<BusDeviceCap, Write>,
            _device: &BusDevice,
            want: u16,
        ) -> Result<MsiConfig, i32> {
            if want <= 1 {
                return Ok(MsiConfig {
                    dev: cap.token,
                    granted: 0,
                    base_kvec: 0,
                });
            }
            let mut n = 1u16 << (15 - want.leading_zeros().min(15));
            loop {
                let (mut count, mut base, mut addr, mut data) = (0u16, 0u16, 0u64, 0u32);
                // SAFETY: four live outputs; the KABI validates the token.
                let r = unsafe {
                    ffi::narf_msi_enable(cap.token, n, &mut count, &mut base, &mut addr, &mut data)
                };
                match r {
                    0 => {
                        return Ok(MsiConfig {
                            dev: cap.token,
                            granted: count,
                            base_kvec: base,
                        })
                    }
                    -28 if n > 1 => n /= 2,
                    e => return Err(e),
                }
            }
        }

        /// Bind vector ids `base..base + granted` to the granted kernel
        /// vectors (`activate_msi`: the kernel placed them at the grant).
        ///
        /// # Safety
        /// As built in.
        pub unsafe fn activate_msi(
            cfg: &mut MsiConfig,
            base: u8,
            _affinity: Option<&[super::super::narf_interrupts::affinity::IrqAffinityDesc]>,
        ) -> Result<(), i32> {
            for i in 0..cfg.granted {
                rt::vec_bind(base + i as u8, cfg.dev, cfg.base_kvec + i)?;
            }
            Ok(())
        }

        /// # Safety
        /// As built in.
        pub unsafe fn enable(cfg: &MsiConfig) -> Result<(), i32> {
            // SAFETY: the KABI validates the token.
            ffi::rc(unsafe { ffi::narf_msi_set_enabled(cfg.dev, 1) })
        }

        /// # Safety
        /// As built in.
        pub unsafe fn disable(cfg: &MsiConfig) -> Result<(), i32> {
            // SAFETY: the KABI validates the token.
            ffi::rc(unsafe { ffi::narf_msi_set_enabled(cfg.dev, 0) })
        }
    }

    /// `narf_bus::pci`: configuration space through the KABI.
    pub mod pci {
        use super::super::super::ffi;
        use super::super::narf_capabilities::{Cap, Write};
        use super::{BusDevice, BusDeviceCap};

        /// `PciPowerState` (PMCSR PowerState).
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum PciPowerState {
            D0,
            D1,
            D2,
            D3Hot,
        }

        /// The function's power state: unknown through the KABI (the
        /// kernel's `narf_pci_prepare_probe` powered it before probe).
        pub fn power_state(
            _cap: &Cap<BusDeviceCap, Write>,
            _device: &BusDevice,
        ) -> Result<Option<PciPowerState>, i32> {
            Ok(None)
        }

        /// `pci_set_power_state` over the PM op channel.
        pub fn set_power_state(
            cap: &Cap<BusDeviceCap, Write>,
            _device: &BusDevice,
            state: PciPowerState,
        ) -> Result<(), i32> {
            let arg = match state {
                PciPowerState::D0 => 0,
                PciPowerState::D1 => 1,
                PciPowerState::D2 => 2,
                PciPowerState::D3Hot => 3,
            };
            // SAFETY: plain values; the KABI validates the token.
            ffi::rc(unsafe { ffi::narf_pci_pm_op(cap.token, ffi::PM_OP_SET_POWER_STATE, arg) })
        }

        /// Command-register bits.
        pub mod cmd {
            pub const MEM_SPACE: u16 = 1 << 1;
            pub const BUS_MASTER: u16 = 1 << 2;
            pub const INTX_DISABLE: u16 = 1 << 10;
        }

        /// The first device-specific dword: Atlantic's PM capability
        /// header, all-ones once the function is gone.
        const PRESENCE_DWORD: u16 = 0x40;

        /// `pci_read_config_dword`. The standard header is not readable
        /// through the KABI: dword 0 (vendor / device) and dword 2
        /// (revision / class) come from the identity record, dword 0 only
        /// while the function still answers at 0x40 (`pci_device_is_present`
        /// semantics); everything else is `narf_pci_config_read32`
        /// (0x40..0x1000).
        pub fn read_config32(
            cap: &Cap<BusDeviceCap, Write>,
            device: &BusDevice,
            off: u16,
        ) -> Result<u32, i32> {
            match off {
                0 => {
                    let mut probe = u32::MAX;
                    // SAFETY: a live output; the KABI validates the token.
                    let r = unsafe {
                        ffi::narf_pci_config_read32(cap.token, PRESENCE_DWORD, &mut probe)
                    };
                    if r != 0 || probe == u32::MAX {
                        return Ok(u32::MAX);
                    }
                    Ok(u32::from(device.id.vendor) | (u32::from(device.id.device) << 16))
                }
                8 => Ok(u32::from(device.revision) | (device.id.class << 8)),
                o if o >= 0x40 => {
                    let mut v = 0u32;
                    // SAFETY: a live output; the KABI validates the token
                    // and the offset.
                    ffi::rc(unsafe { ffi::narf_pci_config_read32(cap.token, o, &mut v) })?;
                    Ok(v)
                }
                _ => Err(-1),
            }
        }

        fn command(cap: &Cap<BusDeviceCap, Write>, clear: u16, set: u16) -> Result<u16, i32> {
            let mut out = 0u16;
            // SAFETY: a live output; the KABI validates the token and bits.
            ffi::rc(unsafe { ffi::narf_pci_command(cap.token, clear, set, &mut out) })?;
            Ok(out)
        }

        /// Set Command bits (decode, master, INTx disable).
        pub fn set_command(
            cap: &Cap<BusDeviceCap, Write>,
            _device: &BusDevice,
            bits: u16,
        ) -> Result<u16, i32> {
            command(cap, 0, bits)
        }

        /// Clear Command bits.
        pub fn clear_command(
            cap: &Cap<BusDeviceCap, Write>,
            _device: &BusDevice,
            bits: u16,
        ) -> Result<u16, i32> {
            command(cap, bits, 0)
        }

        /// The Interrupt Pin (standard header 0x3D, `narf_pci_intx_pin`).
        pub fn read_intx_pin(
            cap: &Cap<BusDeviceCap, Write>,
            _device: &BusDevice,
        ) -> Result<u8, i32> {
            super::super::super::ctl_pci::intx_pin(cap.token)
        }

        /// The upstream bridge (not visible to a module): the kernel's
        /// INTx route swizzles through the bridges itself
        /// (`narf_pci_intx_route`).
        pub fn upstream_bridge(_device: &BusDevice) -> Option<BusDevice> {
            None
        }

        /// The devfn path from the root bus: the kernel walks it for the
        /// function (`narf_pci_of_node_props`), so the path names the
        /// function's token.
        pub fn devfn_path(device: &BusDevice) -> Option<super::super::super::ctl_pci::DevfnPath> {
            Some(super::super::super::ctl_pci::DevfnPath {
                token: device.token,
            })
        }
    }

    /// `narf_bus::wakeup`.
    pub mod wakeup {
        use super::super::narf_capabilities::{Cap, Write};
        use super::{BusDevice, BusDeviceCap};

        /// `WakeupError`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum WakeupError {
            NotCapable,
            Exists,
            AuthorityRevoked,
        }

        /// `device_set_wakeup_enable`, on the PCI PM state the driver
        /// registered (`narf_pci_pm_op`; before that registration the
        /// function is not wakeup-capable).
        pub fn device_set_wakeup_enable(
            cap: &Cap<BusDeviceCap, Write>,
            _device: &BusDevice,
            enable: bool,
        ) -> Result<(), WakeupError> {
            // SAFETY: plain values; the KABI validates the token.
            match unsafe {
                super::super::super::ffi::narf_pci_pm_op(
                    cap.token,
                    super::super::super::ffi::PM_OP_SET_WAKEUP_ENABLE,
                    u32::from(enable),
                )
            } {
                0 => Ok(()),
                -17 => Err(WakeupError::Exists),
                -1 => Err(WakeupError::AuthorityRevoked),
                _ => Err(WakeupError::NotCapable),
            }
        }
    }

    /// `narf_bus::dma`.
    /// `narf_bus::of_net`: the kernel reads the node's NVMEM cell.
    pub mod of_net {
        use super::super::super::ctl_pci::{self, PropIter};
        use super::super::narf_firmware_fdt::Fdt;

        /// `of_get_mac_address_nvmem` (`narf_pci_of_mac_nvmem` for the
        /// function `props` belongs to); positive errnos, as built in.
        pub fn of_get_mac_address_nvmem(_blob: Fdt, props: PropIter<'_>) -> Result<[u8; 6], i32> {
            ctl_pci::of_mac_nvmem(props.token()).map_err(|e| -e)
        }
    }

    pub mod dma {
        use super::{BusDevice, DmaDevice};

        /// `pci_dma_configure`: module DMA is coherent, charged to the
        /// function's own context.
        pub fn configure(device: &BusDevice) -> Result<DmaDevice, ()> {
            Ok(DmaDevice::for_token(device.token))
        }
    }
}

/// `narf_driver_runtime`: the dual-build runtime's names.
pub mod narf_driver_runtime {
    pub use super::narf_bus::{map_bar, BusDevice, BusDeviceCap, MmioRegion};
    pub use super::narf_capabilities::{Cap, Write};
    pub use super::narf_io::{alloc_coherent, DmaBuffer};
    pub use super::narf_lib_id::DomainId;
    pub use narf_module_rt::sync::SpinLock as Lock;
}

/// `narf_interrupts`: module-local vector ids and their waits.
pub mod narf_interrupts {
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll};

    use super::super::rt;
    use super::super::sched::narf_time::Deadline;

    /// Why a wait ended without an interrupt.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct WaitError;

    /// `narf_interrupts::vector`: module-local ids (see `rt`).
    pub mod vector {
        use super::super::super::rt;

        /// No id free.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct VectorError;

        pub fn alloc() -> Result<u8, VectorError> {
            rt::vec_alloc(1, 1).ok_or(VectorError)
        }

        pub fn alloc_block_aligned(n: u8, align: u8) -> Result<u8, VectorError> {
            rt::vec_alloc(n, align).ok_or(VectorError)
        }

        pub fn free(v: u8) -> Result<(), VectorError> {
            if rt::vec_free(v) {
                Ok(())
            } else {
                Err(VectorError)
            }
        }
    }

    /// `narf_interrupts::affinity`: hints only, as built in (the kernel's
    /// interrupt core places every vector the KABI claims).
    pub mod affinity {
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct AffinityError;

        /// `IrqAffinityDesc`: the module build passes none (no managed
        /// affinity through the KABI).
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum IrqAffinityDesc {}

        /// `irq_effective_cpu`: the CPU of a module vector id is not
        /// reported by the KABI.
        pub fn irq_effective_cpu(_vector: u8) -> Option<usize> {
            None
        }

        pub fn irq_update_affinity_hint(
            _vector: u8,
            _mask: Option<&crate::os::narf_lib::cpumask::CpuMask>,
        ) -> Result<(), AffinityError> {
            Ok(())
        }
    }

    /// `narf_interrupts::irq_thread`: the module executor has no
    /// placement, so an interrupt task is a plain task there.
    pub mod irq_thread {
        use core::future::Future;

        use super::super::super::sched::narf_scheduler::{self, TaskId};

        /// `spawn_irq_thread`: [`narf_scheduler::spawn`].
        pub fn spawn_irq_thread<F: Future<Output = ()> + Send + 'static>(
            _vector: u8,
            f: F,
        ) -> TaskId {
            narf_scheduler::spawn(f)
        }
    }

    /// `wait_for_irq_until`'s future.
    #[derive(Debug)]
    pub struct IrqWait {
        v: u8,
        seen: u64,
        deadline: Deadline,
    }

    impl Future for IrqWait {
        type Output = Result<(), WaitError>;

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            if rt::vec_fired(self.v) != self.seen {
                return Poll::Ready(Ok(()));
            }
            if self.deadline.expired() || !rt::vec_live(self.v) {
                return Poll::Ready(Err(WaitError));
            }
            // The vector's callback runs the executor after counting.
            Poll::Pending
        }
    }

    /// `wait_for_irq_until`: the next interrupt on vector id `v` after
    /// this call, or `Err` at `deadline`.
    pub fn wait_for_irq_until(v: u8, deadline: Deadline) -> IrqWait {
        IrqWait {
            v,
            seen: rt::vec_fired(v),
            deadline,
        }
    }

    /// `narf_interrupts::of_irq`: `of_irq_parse_and_map_pci` for the
    /// probed function at `(domain, bus, devfn)` is the kernel's
    /// (`narf_pci_intx_route`: the pin swizzled to the root bus, then every
    /// `interrupt-map` nexus); a GIC route comes back as the controller
    /// [`GIC`] with `<0 spi level>`-shaped args.
    pub mod of_irq {
        use super::super::super::ctl_pci;
        use super::super::narf_firmware_fdt::Fdt;

        /// The controller of a kernel-resolved GIC route.
        pub const GIC: u32 = u32::MAX;

        /// A resolved interrupt specifier.
        #[derive(Copy, Clone, Debug)]
        pub struct OfIrq {
            pub controller: u32,
            pub args: [u32; 4],
            pub count: usize,
        }

        pub fn pci_intx(_blob: Fdt, domain: u16, bus: u8, devfn: u8, _pin: u8) -> Option<OfIrq> {
            let token = ctl_pci::token_at(domain, bus, devfn)?;
            let (line, flags) = ctl_pci::intx_route(token)?;
            (flags & ctl_pci::INTX_GIC != 0).then_some(OfIrq {
                controller: GIC,
                args: [line, u32::from(flags & ctl_pci::INTX_LEVEL != 0), 0, 0],
                count: 2,
            })
        }

        pub fn is_gic(_blob: Fdt, phandle: u32) -> bool {
            phandle == GIC
        }

        /// `(intid, level)` of a kernel-resolved GIC route.
        pub fn gic_spi(irq: &OfIrq) -> Option<(u32, bool)> {
            (irq.controller == GIC && irq.count == 2).then_some((irq.args[0], irq.args[1] != 0))
        }
    }

    /// `narf_interrupts::oneshot`: the function's INTx line, bound by the
    /// kernel (`narf_pci_intx_bind`) after the route lookup the driver
    /// made, its deliveries counted on a module vector id.
    pub mod oneshot {
        use alloc::sync::Arc;

        use super::super::super::ctl_pci::{self, IntxLine};

        /// `oneshot::Line`.
        #[derive(Debug)]
        pub struct Line(IntxLine);

        impl Line {
            /// # Safety
            /// As built in.
            pub unsafe fn bind_spi(
                intid: u32,
                _name: &'static str,
                _hook: Arc<dyn Fn() + Send + Sync>,
            ) -> Result<Line, ()> {
                ctl_pci::intx_bind(intid, true).map(Line)
            }

            /// # Safety
            /// As built in.
            pub unsafe fn bind_exclusive_polarity(
                gsi: u32,
                _active_low: bool,
                _name: &'static str,
                _hook: Arc<dyn Fn() + Send + Sync>,
            ) -> Result<Line, ()> {
                ctl_pci::intx_bind(gsi, false).map(Line)
            }

            /// # Safety
            /// As built in.
            pub unsafe fn bind_spi_trigger(
                intid: u32,
                _level: bool,
                _name: &'static str,
                _hook: Arc<dyn Fn() + Send + Sync>,
            ) -> Result<Line, ()> {
                ctl_pci::intx_bind(intid, true).map(Line)
            }

            pub fn vector(&self) -> u8 {
                self.0.vector()
            }

            pub fn unmask(&self) {
                self.0.unmask()
            }

            /// Linux `enable_irq_wake` / `disable_irq_wake` for this line
            /// (`narf_pci_intx_set_wake`).
            pub fn set_wake(&self, on: bool) -> Result<(), super::wake::WakeError> {
                self.0.set_wake(on).map_err(|e| match e {
                    -22 => super::wake::WakeError::InvalidVector,
                    _ => super::wake::WakeError::Unsupported,
                })
            }

            pub fn wake_armed(&self) -> bool {
                self.0.wake_armed()
            }
        }
    }

    /// `narf_interrupts::wake`: why a line cannot be a wake source.
    pub mod wake {
        /// `WakeError`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum WakeError {
            /// The interrupt controller cannot route a wake.
            Unsupported,
            /// Not a wake-capable vector.
            InvalidVector,
            /// Wake depth would overflow.
            Overflow,
            /// A disable without a matching enable.
            Unbalanced,
        }
    }
}

/// `narf_power`: device PM and the PCI bus PM layer.
pub mod narf_power {
    /// `narf_power::device_pm`.
    pub mod device_pm {
        /// `DevicePmError`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum DevicePmError {
            Busy,
            DriverError,
        }

        /// `DevicePmOps` (`struct dev_pm_ops`).
        pub trait DevicePmOps: Send + Sync {
            fn suspend(&self) -> Result<(), DevicePmError>;
            fn resume(&self) -> Result<(), DevicePmError>;
            fn freeze(&self) -> Result<(), DevicePmError> {
                self.suspend()
            }
            fn thaw(&self) -> Result<(), DevicePmError> {
                self.resume()
            }
            fn poweroff(&self) -> Result<(), DevicePmError> {
                self.suspend()
            }
            fn restore(&self) -> Result<(), DevicePmError> {
                self.resume()
            }
        }

        /// `unregister_device_pm`.
        pub fn unregister_device_pm(name: &str) {
            super::pci_pm::unregister(name);
        }
    }

    /// `narf_power::pci_acpi`: the `_PRT` INTx walk, the kernel's
    /// (`narf_pci_intx_route`).
    pub mod pci_acpi {
        use super::super::super::ctl_pci;
        use super::super::narf_bus::{BusDevice, BusDeviceCap};
        use super::super::narf_capabilities::{Cap, Write};

        /// A routed INTx (`acpi_pci_irq_lookup`).
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct PciIrq {
            pub gsi: u32,
            pub level: bool,
            pub active_low: bool,
        }

        pub fn acpi_pci_irq_lookup(
            endpoint: &Cap<BusDeviceCap, Write>,
            _device: BusDevice,
            _pin: u8,
        ) -> Option<PciIrq> {
            let (gsi, flags) = ctl_pci::intx_route(endpoint.token)?;
            (flags & ctl_pci::INTX_GIC == 0).then_some(PciIrq {
                gsi,
                level: flags & ctl_pci::INTX_LEVEL != 0,
                active_low: flags & ctl_pci::INTX_ACTIVE_LOW != 0,
            })
        }
    }

    /// `narf_power::pci_pm`: the PCI bus PM layer of the function, held by
    /// the kernel (`narf_pci_pm_register` / `narf_pci_pm_op`).
    pub mod pci_pm {
        use alloc::sync::Arc;
        use alloc::vec::Vec;

        use narf_module_rt::sync::SpinLock;

        use super::super::super::ffi;
        use super::super::narf_bus::{BusDevice, BusDeviceCap};
        use super::super::narf_capabilities::{Cap, Write};
        use super::device_pm::{DevicePmError, DevicePmOps};

        /// `PciState` (`pci_power_t`).
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum PciState {
            D0,
            D1,
            D2,
            D3Hot,
            D3Cold,
        }

        /// The function's PCI PM state: the kernel's `PciDevPm`, reached
        /// once [`register_pci_driver_pm`] registered it.
        #[derive(Debug)]
        pub struct PciDevPm {
            token: u64,
        }

        impl PciDevPm {
            pub fn new(cap: Cap<BusDeviceCap, Write>, _device: BusDevice) -> Arc<Self> {
                Arc::new(Self { token: cap.token })
            }

            fn op(&self, op: u32, arg: u32) -> i32 {
                // SAFETY: plain values; the KABI validates the token.
                unsafe { ffi::narf_pci_pm_op(self.token, op, arg) }
            }

            /// `pci_set_power_state`.
            pub fn pci_set_power_state(&self, state: PciState) -> i32 {
                let arg = match state {
                    PciState::D0 => 0,
                    PciState::D1 => 1,
                    PciState::D2 => 2,
                    PciState::D3Hot => 3,
                    PciState::D3Cold => 4,
                };
                self.op(ffi::PM_OP_SET_POWER_STATE, arg)
            }

            /// `pci_save_state`.
            pub fn pci_save_state(&self) -> i32 {
                self.op(ffi::PM_OP_SAVE_STATE, 0)
            }

            /// `pci_restore_state`.
            pub fn pci_restore_state(&self) {
                let _ = self.op(ffi::PM_OP_RESTORE_STATE, 0);
            }

            /// `pci_wake_from_d3`.
            pub fn pci_wake_from_d3(&self, enable: bool) -> i32 {
                self.op(ffi::PM_OP_WAKE_FROM_D3, u32::from(enable))
            }
        }

        struct Registered {
            token: u64,
            name: alloc::string::String,
            ops: crate::os::narf_lib::tcb_arena::TcbArc<dyn DevicePmOps>,
        }

        static OPS: SpinLock<Vec<Registered>> = SpinLock::new(Vec::new());

        /// The system-PM upcall (`narf_pci_pm_register`'s callback): one
        /// `dev_pm_ops` phase of the device `cookie` names.
        extern "C" fn pm_upcall(cookie: u64, phase: u32) -> i32 {
            let Some(ops) = OPS
                .lock()
                .iter()
                .find(|r| r.token == cookie)
                .map(|r| r.ops.clone())
            else {
                return 0;
            };
            let r = match phase {
                1 => ops.suspend(),
                2 => ops.resume(),
                3 => ops.freeze(),
                4 => ops.thaw(),
                5 => ops.poweroff(),
                6 => ops.restore(),
                _ => return -22,
            };
            match r {
                Ok(()) => 0,
                Err(DevicePmError::Busy) => -16,
                Err(DevicePmError::DriverError) => -5,
            }
        }

        /// `pci_bus_type.pm` around the driver's `dev_pm_ops`: registered
        /// with the kernel's PCI bus PM layer under interface `name`.
        pub fn register_pci_driver_pm(
            name: &str,
            pm: Arc<PciDevPm>,
            ops: crate::os::narf_lib::tcb_arena::TcbArc<dyn DevicePmOps>,
        ) {
            let ifindex = super::super::super::net::narf_net::iface::ifindex_of(name).unwrap_or(0);
            OPS.lock().push(Registered {
                token: pm.token,
                name: alloc::string::String::from(name),
                ops,
            });
            // SAFETY: `pm_upcall` is module text; the kernel withdraws the
            // registration with the device context.
            let _ = unsafe {
                ffi::narf_pci_pm_register(pm.token, ifindex, pm_upcall as usize, pm.token)
            };
        }

        /// `unregister_device_pm` for the registration under `name`.
        pub(crate) fn unregister(name: &str) {
            let token = {
                let mut g = OPS.lock();
                let Some(i) = g.iter().position(|r| r.name == name) else {
                    return;
                };
                g.swap_remove(i).token
            };
            // SAFETY: plain value; the KABI validates the token.
            let _ = unsafe { ffi::narf_pci_pm_unregister(token) };
        }
    }
}

/// `narf_drivers`: the bound-driver record (the loader already records
/// the module and its device contexts).
pub mod narf_drivers {
    use alloc::string::String;

    use super::narf_lib_id::DomainId;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum BoundKind {
        Net,
    }

    impl BoundKind {
        pub fn default_domain(self) -> DomainId {
            DomainId::DRIVER_0
        }
    }

    #[derive(Clone, Debug)]
    pub struct BoundDriver {
        pub name: String,
        pub kind: BoundKind,
        pub pci_vid: Option<u16>,
        pub pci_did: Option<u16>,
        pub domain: DomainId,
    }

    pub fn record_bound(_b: BoundDriver) {}
}

/// `narf_firmware_fdt`: the kernel reads the Devicetree for the probed
/// function (`narf_pci_of_node_props`); [`Fdt`] only marks that a query
/// may be made.
pub mod narf_firmware_fdt {
    use super::super::ctl_pci::{self, DevfnPath, PropIter};

    /// The firmware blob, held by the kernel.
    #[derive(Copy, Clone, Debug)]
    pub struct Fdt;

    /// # Safety
    /// As built in.
    pub unsafe fn discover(_addr: usize, _max: usize) -> Option<Fdt> {
        Some(Fdt)
    }

    /// Visit the node of the PCI function `devfns` names:
    /// `f(node, properties, depth)`. Nothing without a Devicetree or node.
    pub fn for_pci_function<F>(_blob: Fdt, _segment: u16, devfns: &DevfnPath, mut f: F)
    where
        F: FnMut(u32, PropIter<'_>, u32),
    {
        if let Some(props) = ctl_pci::of_node_props(devfns.token) {
            f(0, PropIter::new(&props, devfns.token), 0);
        }
    }

    /// `narf_firmware_fdt::pci` (the aarch64 INTx walk is the kernel's:
    /// `narf_interrupts::of_irq::pci_intx`).
    pub mod pci {
        use super::Fdt;

        /// An `interrupt-map` resolution (never built here).
        #[derive(Copy, Clone, Debug)]
        pub enum IntxRoute {}

        pub fn intx_route(
            _blob: Fdt,
            _seg: u16,
            _bus: u8,
            _devfn: u8,
            _pin: u8,
        ) -> Option<IntxRoute> {
            None
        }

        pub fn gic_spi(route: &IntxRoute) -> Option<(u32, bool)> {
            match *route {}
        }
    }
}
