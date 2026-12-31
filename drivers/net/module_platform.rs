// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Runtime used by the wired drivers' shared hardware code. Module DMA
//! carries separate CPU and bus addresses; neither may stand in for the other.

#[cfg(feature = "builtin")]
pub use narf_bus::{map_bar, BusDevice, MmioRegion};
#[cfg(feature = "builtin")]
pub use narf_io::DmaBuffer;

#[cfg(feature = "builtin")]
pub fn alloc_dma(device: &BusDevice, len: usize) -> Result<DmaBuffer, ()> {
    let dma = narf_bus::dma::configure_masked(device, u64::MAX).map_err(|_| ())?;
    dma.alloc_coherent(len, narf_lib::id::DomainId::DRIVER_0)
        .map_err(|_| ())
}

#[cfg(feature = "builtin")]
#[allow(dead_code)] // Shared platform: only drivers with bounded diagnostics use this.
pub fn mmio_len(region: &MmioRegion) -> Option<u64> {
    Some(region.len)
}

#[cfg(feature = "module")]
pub use module::*;

#[cfg(feature = "module")]
#[allow(dead_code)] // Each chip uses a different subset of this shared platform.
mod module {
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};

    pub use narf_module_rt::sync::SpinLock as Lock;

    pub mod ffi {
        unsafe extern "C" {
            pub fn narf_register_dt_driver(
                name: *const u8,
                len: usize,
                compatible: *const u8,
                compatible_len: usize,
                probe: usize,
            ) -> i32;
            pub fn narf_dt_property(
                dev: u64,
                name: *const u8,
                name_len: usize,
                out: *mut u8,
                cap: usize,
                out_len: *mut usize,
            ) -> i32;
            pub fn narf_dt_phandle_property(
                dev: u64,
                handle_name: *const u8,
                handle_name_len: usize,
                name: *const u8,
                name_len: usize,
                out: *mut u8,
                cap: usize,
                out_len: *mut usize,
            ) -> i32;
            pub fn narf_register_pci_driver(
                name: *const u8,
                len: usize,
                vendor: u16,
                device: u16,
                probe: usize,
            ) -> i32;
            pub fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
            pub fn narf_pci_prepare_probe(dev: u64) -> i32;
            pub fn narf_pci_register_remove(dev: u64, callback: usize, cookie: u64) -> i32;
            pub fn narf_pci_register_shutdown(dev: u64, callback: usize, cookie: u64) -> i32;
            pub fn narf_pci_power(dev: u64, op: u32, arg: u32) -> i32;
            pub fn narf_device_pm_register(dev: u64, callback: usize) -> i32;
            pub fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
            pub fn narf_mlx4_reset(dev: u64) -> i32;
            pub fn narf_pci_command(dev: u64, clear: u16, set: u16, out: *mut u16) -> i32;
            pub fn narf_bar_map_control(dev: u64, bar: u8) -> u64;
            pub fn narf_bar_len(dev: u64, bar: u64, out: *mut u64) -> i32;
            pub fn narf_mmio_read8(dev: u64, bar: u64, off: u64, out: *mut u8) -> i32;
            pub fn narf_mmio_read16(dev: u64, bar: u64, off: u64, out: *mut u16) -> i32;
            pub fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
            pub fn narf_mmio_write8(dev: u64, bar: u64, off: u64, val: u8) -> i32;
            pub fn narf_mmio_write16(dev: u64, bar: u64, off: u64, val: u16) -> i32;
            pub fn narf_mmio_write32(dev: u64, bar: u64, off: u64, val: u32) -> i32;
            pub fn narf_dma_alloc_mapped(
                dev: u64,
                len: usize,
                bits: u32,
                cpu: *mut usize,
                bus: *mut u64,
                reserved: *mut usize,
            ) -> u64;
            pub fn narf_dma_free(dev: u64, handle: u64) -> i32;
            pub fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
            pub fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
            pub fn narf_msix_enable(dev: u64) -> i32;
            pub fn narf_msix_claim(dev: u64, vector: *mut u16) -> i32;
            pub fn narf_irq_mask_on_entry(dev: u64, vector: u16, bar: u64, offset: u64) -> i32;
            pub fn narf_pci_intx_bind(
                dev: u64,
                callback: usize,
                cookie: u64,
                out_vector: *mut u16,
            ) -> i32;
            pub fn narf_pci_intx_unmask(dev: u64) -> i32;
            pub fn narf_pci_intx_release(dev: u64) -> i32;
            pub fn narf_spawn_irq_poller(
                dev: u64,
                vector: u16,
                callback: usize,
                cookie: u64,
            ) -> i32;
            pub fn narf_netif_set_rx_drain(dev: u64, ifindex: u32, callback: usize) -> i32;
            pub fn narf_spawn_budgeted_poller(dev: u64, callback: usize, cookie: u64) -> i32;
            pub fn narf_netif_enable_tx_queue(dev: u64, ifindex: u32, ring_len: u32) -> i32;
            pub fn narf_netif_tx_complete(dev: u64, ifindex: u32, packets: u32, bytes: u64) -> i32;
            pub fn narf_netif_tx_quiesce(dev: u64, ifindex: u32) -> i32;
            pub fn narf_netif_tx_reset(dev: u64, ifindex: u32, running: u32) -> i32;
            pub fn narf_netif_register_with_metadata(
                dev: u64,
                mac: *const u8,
                tx: usize,
                index: *mut u32,
            ) -> i32;
            pub fn narf_netif_set_control(dev: u64, index: u32, callback: usize) -> i32;
            pub fn narf_netif_register_with_context(
                dev: u64,
                mac: *const u8,
                tx: usize,
                ifindex: *mut u32,
            ) -> i32;
            pub fn narf_netif_set_link_info(
                dev: u64,
                ifindex: u32,
                carrier: u32,
                speed: u32,
                duplex: u32,
            ) -> i32;
            pub fn narf_netif_set_link(dev: u64, ifindex: u32, carrier: u32) -> i32;
            pub fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32;
            pub fn narf_udelay(ns: u64) -> i32;
            pub fn narf_firmware_open(
                name: *const u8,
                len: usize,
                handle: *mut u64,
                size: *mut usize,
            ) -> i32;
            pub fn narf_firmware_read(
                handle: u64,
                off: u64,
                buf: *mut u8,
                len: usize,
                copied: *mut usize,
            ) -> i32;
            pub fn narf_firmware_close(handle: u64) -> i32;
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub struct BusDevice {
        pub token: u64,
        pub vendor: u16,
        pub device: u16,
        pub function: u8,
    }

    impl BusDevice {
        pub fn from_token(token: u64) -> Result<Self, i32> {
            let mut id = [0u8; 16];
            // SAFETY: the KABI validates the token and writes this local record.
            result(unsafe { ffi::narf_pci_identity(token, id.as_mut_ptr(), id.len()) })?;
            Ok(Self {
                token,
                vendor: u16::from_le_bytes([id[0], id[1]]),
                device: u16::from_le_bytes([id[2], id[3]]),
                function: id[15] & 7,
            })
        }

        /// A Devicetree platform device: the token the DT probe
        /// received, whose first `reg` window the kernel pre-mapped
        /// as BAR handle 1. No PCI identity exists to read.
        pub fn dt(token: u64) -> Self {
            Self {
                token,
                vendor: 0,
                device: 0,
                function: 0,
            }
        }

        /// Raw bytes of a property on this device's DT node.
        pub fn dt_property(&self, name: &str, out: &mut [u8]) -> Result<usize, i32> {
            let mut len = 0;
            // SAFETY: name/out/out_len live through the call; the
            // kernel validates the token and bounds the copy.
            result(unsafe {
                ffi::narf_dt_property(
                    self.token,
                    name.as_ptr(),
                    name.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut len,
                )
            })?;
            Ok(len)
        }

        /// Raw bytes of property `name` on the node this device's
        /// `handle` property references by phandle.
        pub fn dt_phandle_property(
            &self,
            handle: &str,
            name: &str,
            out: &mut [u8],
        ) -> Result<usize, i32> {
            let mut len = 0;
            // SAFETY: as `dt_property`.
            result(unsafe {
                ffi::narf_dt_phandle_property(
                    self.token,
                    handle.as_ptr(),
                    handle.len(),
                    name.as_ptr(),
                    name.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut len,
                )
            })?;
            Ok(len)
        }

        pub fn prepare(&self) -> Result<(), i32> {
            // SAFETY: token was supplied to this module's probe; KABI checks ownership.
            result(unsafe { ffi::narf_pci_prepare_probe(self.token) })?;
            // A timeout does not prove DMA quiescence. Keep mappings pinned on
            // failed probe/unload until a real reset-and-drain path exists.
            // SAFETY: device token belongs to this probe; KABI checks its live grant.
            result(unsafe { ffi::narf_dma_retain_on_teardown(self.token, 1) })
        }

        /// DT probe preparation: pin DMA mappings on teardown (a
        /// timeout does not prove DMA quiescence), as `prepare`
        /// does for PCI. There is no PCI decode to park or enable.
        pub fn dt_prepare(&self) -> Result<(), i32> {
            // SAFETY: device token belongs to this probe; KABI checks
            // its live grant.
            result(unsafe { ffi::narf_dma_retain_on_teardown(self.token, 1) })
        }

        pub fn enable(&self) -> Result<(), i32> {
            let mut command = 0;
            // SAFETY: output is live and the KABI checks device authority.
            result(unsafe { ffi::narf_pci_command(self.token, 0, 0x406, &mut command) })?;
            if command & 0x406 == 0x406 {
                Ok(())
            } else {
                Err(-5)
            }
        }
    }

    pub fn result(rc: i32) -> Result<(), i32> {
        if rc == 0 {
            Ok(())
        } else {
            Err(rc)
        }
    }

    #[derive(Debug)]
    pub struct MmioRegion {
        dev: u64,
        bar: u64,
        failed: AtomicBool,
    }

    macro_rules! access {
        ($read:ident, $write:ident, $ty:ty, $ffi_read:ident, $ffi_write:ident) => {
            /// # Safety
            /// The offset names a register of the documented width.
            pub unsafe fn $read(&self, off: u64) -> $ty {
                let mut value = <$ty>::MAX;
                // SAFETY: local output; kernel validates ownership, alignment and bounds.
                if unsafe { ffi::$ffi_read(self.dev, self.bar, off, &mut value) } != 0 {
                    self.failed.store(true, Ordering::Release);
                }
                value
            }
            /// # Safety
            /// The offset names a writable register of the documented width.
            pub unsafe fn $write(&self, off: u64, value: $ty) {
                // SAFETY: kernel validates ownership, alignment and bounds.
                if unsafe { ffi::$ffi_write(self.dev, self.bar, off, value) } != 0 {
                    self.failed.store(true, Ordering::Release);
                }
            }
        };
    }

    impl MmioRegion {
        access!(read8, write8, u8, narf_mmio_read8, narf_mmio_write8);
        access!(read16, write16, u16, narf_mmio_read16, narf_mmio_write16);
        access!(read32, write32, u32, narf_mmio_read32, narf_mmio_write32);
        pub fn failed(&self) -> bool {
            self.failed.load(Ordering::Acquire)
        }
    }

    pub fn mmio_len(region: &MmioRegion) -> Option<u64> {
        let mut len = 0;
        // SAFETY: live device/BAR handles and writable local output.
        (unsafe { ffi::narf_bar_len(region.dev, region.bar, &mut len) } == 0).then_some(len)
    }

    impl MmioRegion {
        pub fn claim_irq(&self, mask_offset: u64) -> Result<u16, i32> {
            let mut vector = 0;
            // SAFETY: this live device owns the BAR and output; interrupts are
            // masked at the NIC until the task poller has been registered.
            unsafe {
                result(ffi::narf_msix_enable(self.dev))?;
                result(ffi::narf_msix_claim(self.dev, &mut vector))?;
                result(ffi::narf_irq_mask_on_entry(
                    self.dev,
                    vector,
                    self.bar,
                    mask_offset,
                ))?;
            }
            Ok(vector)
        }
    }

    /// The DT node's pre-mapped `reg` window (BAR handle 1, installed
    /// by the kernel's DT probe trampoline).
    pub fn dt_region(device: &BusDevice) -> MmioRegion {
        MmioRegion {
            dev: device.token,
            bar: 1,
            failed: AtomicBool::new(false),
        }
    }

    /// # Safety
    /// The caller owns the device throughout hardware initialization.
    pub unsafe fn map_bar(device: &BusDevice, index: u8) -> Result<MmioRegion, ()> {
        // SAFETY: the KABI sizes/maps the BAR while decode is disabled.
        let bar = unsafe { ffi::narf_bar_map_control(device.token, index) };
        if bar == 0 {
            return Err(());
        }
        Ok(MmioRegion {
            dev: device.token,
            bar,
            failed: AtomicBool::new(false),
        })
    }

    #[derive(Clone, Copy, Debug)]
    pub struct DmaAddr(u64);
    impl DmaAddr {
        pub fn raw(self) -> u64 {
            self.0
        }
    }

    #[derive(Debug)]
    pub struct DmaBuffer {
        dev: u64,
        handle: u64,
        cpu: usize,
        bus: u64,
        len: usize,
    }

    pub fn alloc_dma(device: &BusDevice, len: usize) -> Result<DmaBuffer, ()> {
        alloc_dma_masked(device, len, 64)
    }

    /// Coherent DMA whose whole bus range fits in `bits` address bits
    /// (Linux `dma_set_mask(dev, DMA_BIT_MASK(bits))` before allocating),
    /// for engines with narrower address registers than the host.
    pub fn alloc_dma_masked(device: &BusDevice, len: usize, bits: u32) -> Result<DmaBuffer, ()> {
        let (mut cpu, mut bus, mut reserved) = (0, 0, 0);
        // SAFETY: writable outputs; KABI owns allocation and IOMMU mapping.
        let handle = unsafe {
            ffi::narf_dma_alloc_mapped(device.token, len, bits, &mut cpu, &mut bus, &mut reserved)
        };
        if handle == 0 {
            return Err(());
        }
        // Never hand out a mapping the device cannot address, whatever the
        // allocator returned: the engine would silently truncate it.
        let limit = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        let end = bus.checked_add((len as u64).saturating_sub(1));
        if cpu == 0 || reserved < len || !matches!(end, Some(end) if end <= limit) {
            // SAFETY: nothing has been told this address; it is unused.
            let _ = unsafe { ffi::narf_dma_free(device.token, handle) };
            return Err(());
        }
        Ok(DmaBuffer {
            dev: device.token,
            handle,
            cpu,
            bus,
            len,
        })
    }

    impl DmaBuffer {
        pub fn dma_addr(&self) -> DmaAddr {
            DmaAddr(self.bus)
        }
        pub fn dma_addr_at(&self, off: u64) -> DmaAddr {
            assert!(off < self.len as u64);
            DmaAddr(self.bus + off)
        }
        pub fn cpu_ptr<T>(&self) -> *const T {
            self.cpu as *const T
        }
        pub fn cpu_ptr_at<T>(&self, off: u64) -> *const T {
            assert!(off <= self.len as u64 && core::mem::size_of::<T>() <= self.len - off as usize);
            (self.cpu + off as usize) as *const T
        }
        pub fn cpu_mut_ptr_at<T>(&self, off: u64) -> *mut T {
            self.cpu_ptr_at::<T>(off) as *mut T
        }
        pub fn free_completed(self) {
            // SAFETY: caller only uses this for a mailbox whose command completed.
            let _ = unsafe { ffi::narf_dma_free(self.dev, self.handle) };
        }
    }
    // No Drop: firmware may retain addresses even after failed probe. The
    // kernel context retains mappings on teardown. Completed mailboxes alone
    // may use free_completed; rings/ICM are not freed without a reset proof.

    pub mod time {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct Deadline(narf_module_rt::time::Deadline);
        impl Deadline {
            pub fn after_ms(ms: u64) -> Self {
                Self(narf_module_rt::time::Deadline::after_ms(ms))
            }
            pub fn after_us(us: u64) -> Self {
                Self(narf_module_rt::time::Deadline::after_ns(
                    us.saturating_mul(1000),
                ))
            }
            pub fn expired(self) -> bool {
                self.0.expired()
            }
        }
    }
    pub mod scheduler {
        use super::{ffi, time::Deadline};
        pub fn responsive_spin_until(mut done: impl FnMut() -> bool, deadline: Deadline) -> bool {
            loop {
                if done() {
                    return true;
                }
                if deadline.expired() {
                    return done();
                }
                // SAFETY: bounded 1 us delay also services the kernel's sleep pumps.
                let _ = unsafe { ffi::narf_udelay(1_000) };
            }
        }
    }
    pub mod console {
        #[allow(unused_imports)] // Only drivers that format console messages use this alias.
        pub use narf_module_rt::console::Console as Writer;
    }

    /// Read exactly the reported size; no fixed 4 KiB/64 KiB firmware buffer.
    pub fn firmware(name: &str) -> Result<Vec<u8>, i32> {
        let (mut handle, mut size) = (0, 0);
        // SAFETY: name and both outputs live through the call.
        result(unsafe {
            ffi::narf_firmware_open(name.as_ptr(), name.len(), &mut handle, &mut size)
        })?;
        let read = (|| {
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(size).map_err(|_| -12)?;
            bytes.resize(size, 0);
            let mut offset = 0;
            while offset < size {
                let mut copied = 0;
                let chunk = (size - offset).min(64 * 1024);
                // SAFETY: selected chunk is within the allocated byte vector.
                result(unsafe {
                    ffi::narf_firmware_read(
                        handle,
                        offset as u64,
                        bytes.as_mut_ptr().add(offset),
                        chunk,
                        &mut copied,
                    )
                })?;
                if copied == 0 || copied > chunk {
                    return Err(-5);
                }
                offset += copied;
            }
            Ok(bytes)
        })();
        // SAFETY: close exactly the handle opened above, including on allocation/read failure.
        let _ = unsafe { ffi::narf_firmware_close(handle) };
        read
    }

    // Rust-side metadata for shared descriptor builders. The opt-in C ABI
    // encodes these fields in a u64; Rust layouts never cross the KABI.
    pub mod net {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum L4CsumKind {
            Tcp,
            Udp,
            Sctp,
        }
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct TxMeta {
            pub csum_l4: Option<L4CsumKind>,
            pub tso_mss: Option<u16>,
            pub vlan_tag: Option<u16>,
            pub more: bool,
        }
        impl TxMeta {
            pub fn plain() -> Self {
                Self::default()
            }
        }
    }
}

#[cfg(feature = "module")]
#[path = "module_wake.rs"]
pub mod wake;

#[cfg(feature = "module")]
pub mod network {
    use super::{ffi, result, wake, BusDevice, Lock};
    use alloc::{sync::Arc, vec::Vec};
    use core::sync::atomic::{AtomicBool, Ordering};

    pub trait Nic: Send + Sync {
        fn control_v1(&self) -> bool {
            false
        }
        fn control(&self, _op: u32, _data: &mut [u8]) -> i32 {
            -95
        }
        fn transmit_meta(&self, frame: &[u8], meta: super::net::TxMeta) -> Result<(), i32> {
            // `more` is only an optional doorbell hint. The default path
            // sends each complete frame immediately; actual offload work
            // still needs a driver-specific implementation.
            if meta.csum_l4.is_some() || meta.tso_mss.is_some() || meta.vlan_tag.is_some() {
                return Err(-95);
            }
            self.transmit(frame)
        }
        fn supports_pm(&self) -> bool {
            false
        }
        fn power_event(&self, _event: u32) -> i32 {
            -95
        }
        /// The driver has `.suspend` and `.resume` callbacks, and no runtime
        /// PM ([`Nic::supports_pm`] is for one that has).
        fn sleeps(&self) -> bool {
            false
        }
        /// Stop the device for a system sleep. The platform keeps every other
        /// path but the interrupt out, from before this to after the resume.
        fn suspend(&self) {}
        /// Start it again with empty rings. Its registers may be gone. On an
        /// error the device has to have [`Nic::failed`].
        fn resume(&self) -> Result<(), i32> {
            Ok(())
        }
        /// The driver has `ethtool_ops.get_wol` and `set_wol`.
        fn wake_on_lan(&self) -> Option<&dyn wake::WakeOnLan> {
            None
        }
        fn transmit(&self, frame: &[u8]) -> Result<(), i32>;
        fn poll(&self);
        fn poll_budget(&self) -> bool {
            self.poll();
            false
        }
        // Opt-in promises transmit only enqueues, without pumping or waiting.
        fn tx_ring_len(&self) -> Option<u32> {
            None
        }
        fn irq_vector(&self) -> Option<u16> {
            None
        }
        fn rearm_irq(&self) -> bool {
            false
        }
        fn mask_irq(&self) {}
        fn drain_rx(&self) -> bool {
            false
        }
        fn link_up(&self) -> bool;
        fn link_details(&self) -> (u32, u32) {
            (0, 0)
        }
        fn failed(&self) -> bool;
    }
    struct Bound {
        token: u64,
        ifindex: u32,
        nic: Arc<dyn Nic>,
        polling: AtomicBool,
        transmitting: AtomicBool,
        carrier: AtomicBool,
        /// Last details acknowledged by the kernel. PM invalidates this
        /// cache when it publishes a carrier-only update.
        reported_link: Lock<Option<(bool, u32, u32)>>,
        draining: AtomicBool,
        /// From the suspend callback to the resume callback.
        asleep: AtomicBool,
    }
    static DEVICES: Lock<Vec<Arc<Bound>>> = Lock::new(Vec::new());
    fn lookup(token: u64) -> Option<Arc<Bound>> {
        DEVICES.lock().iter().find(|d| d.token == token).cloned()
    }

    /// The interface that [`publish`] made.
    #[allow(dead_code)] // Used by drivers with ethtool operations of their own.
    pub fn ifindex(token: u64) -> Option<u32> {
        lookup(token).map(|device| device.ifindex)
    }

    #[allow(dead_code)] // Used by drivers with a module-side detach callback.
    pub fn forget(token: u64) {
        DEVICES.lock().retain(|entry| entry.token != token);
    }

    struct Busy<'a>(&'a AtomicBool);
    impl Drop for Busy<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    fn enter(flag: &AtomicBool) -> Option<Busy<'_>> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Busy(flag))
    }
    pub fn publish(device: BusDevice, mac: [u8; 6], nic: Arc<dyn Nic>) -> Result<(), i32> {
        if mac == [0; 6] || mac[0] & 1 != 0 || nic.failed() {
            return Err(-5);
        }
        let mut ifindex = 0;
        let control_v1 = nic.control_v1();
        // SAFETY: live MAC/output, static callbacks. Kernel removes callbacks
        // and drains their upcalls before unloading the module text.
        result(unsafe {
            if control_v1 {
                ffi::narf_netif_register_with_metadata(
                    device.token,
                    mac.as_ptr(),
                    tx_meta as *const () as usize,
                    &mut ifindex,
                )
            } else {
                ffi::narf_netif_register_with_context(
                    device.token,
                    mac.as_ptr(),
                    tx as *const () as usize,
                    &mut ifindex,
                )
            }
        })?;
        let supports_pm = nic.supports_pm();
        let sleeps = nic.sleeps();
        let offered = nic.clone();
        let irq = nic.irq_vector();
        let ring_len = nic.tx_ring_len();
        if let Some(len) = ring_len {
            // SAFETY: Nic's opt-in promises the nonblocking FIFO contract.
            result(unsafe { ffi::narf_netif_enable_tx_queue(device.token, ifindex, len) })?;
        }
        let carrier = nic.link_up();
        // SAFETY: newly registered interface belongs to this device grant.
        result(unsafe { ffi::narf_netif_set_link(device.token, ifindex, u32::from(carrier)) })?;
        DEVICES.lock().push(Arc::new(Bound {
            token: device.token,
            ifindex,
            nic,
            polling: AtomicBool::new(false),
            transmitting: AtomicBool::new(false),
            carrier: AtomicBool::new(carrier),
            reported_link: Lock::new(None),
            draining: AtomicBool::new(false),
            asleep: AtomicBool::new(false),
        }));
        if ring_len.is_some() {
            // SAFETY: drain only moves packets; firmware/recovery stay in poll.
            result(unsafe {
                ffi::narf_netif_set_rx_drain(device.token, ifindex, drain as *const () as usize)
            })?;
        }
        if supports_pm {
            // SAFETY: live device binding; teardown withdraws PM and pins upcalls.
            result(unsafe {
                ffi::narf_device_pm_register(device.token, pm as *const () as usize)
            })?;
        }
        if sleeps {
            // SAFETY: as above; the cookie is the token itself.
            result(unsafe {
                ffi::narf_register_device_pm(
                    device.token,
                    sleep as *const () as usize,
                    device.token,
                )
            })?;
        }
        if let Some(control) = offered.wake_on_lan() {
            // The interface is of use without them.
            if let Err(error) = wake::offer(device.token, ifindex, control, ethtool) {
                narf_module_rt::printkln!("module-net: no ethtool operations ({error})");
            }
        }
        if control_v1 {
            // SAFETY: control callback is pinned and withdrawn with the device.
            result(unsafe {
                ffi::narf_netif_set_control(device.token, ifindex, control as *const () as usize)
            })?;
        }
        // SAFETY: static poll callback and device token remain valid until the kernel drains upcalls.
        result(unsafe {
            if let Some(vector) = irq {
                ffi::narf_spawn_irq_poller(
                    device.token,
                    vector,
                    poll as *const () as usize,
                    device.token,
                )
            } else if ring_len.is_some() {
                ffi::narf_spawn_budgeted_poller(
                    device.token,
                    poll as *const () as usize,
                    device.token,
                )
            } else {
                ffi::narf_spawn_poller(device.token, poll as *const () as usize, device.token)
            }
        })
    }
    extern "C" fn control(token: u64, op: u32, data: *mut u8, len: usize) -> i32 {
        if data.is_null() || len > 32784 {
            return -22;
        }
        let Some(device) = lookup(token) else {
            return -19;
        };
        let Some(_busy) = enter(&device.polling) else {
            return -16;
        };
        if device.asleep.load(Ordering::Acquire) {
            return -16;
        }
        // SAFETY: kernel lends an exclusive in-bounds control buffer for this call.
        device
            .nic
            .control(op, unsafe { core::slice::from_raw_parts_mut(data, len) })
    }
    /// The ethtool operations: Wake-on-LAN alone.
    extern "C" fn ethtool(
        token: u64,
        op: u32,
        request: *const u8,
        request_len: usize,
        reply: *mut u8,
        reply_cap: usize,
        reply_len: *mut usize,
    ) -> i32 {
        let Some(device) = lookup(token) else {
            return -19;
        };
        if device.asleep.load(Ordering::Acquire) {
            return -16;
        }
        let Some(control) = device.nic.wake_on_lan() else {
            return -95;
        };
        let call = wake::Call {
            op,
            request,
            request_len,
            reply,
            reply_cap,
            reply_len,
        };
        // SAFETY: the arguments of this very callback.
        unsafe { wake::answer(token, control, &call) }
    }
    extern "C" fn tx_meta(token: u64, frame: *const u8, len: usize, bits: u64) -> i32 {
        if bits & !0x0000_ffff_ffff_001f != 0 || bits & 3 == 3 {
            return -22;
        }
        let meta = super::net::TxMeta {
            csum_l4: match bits & 3 {
                1 => Some(super::net::L4CsumKind::Tcp),
                2 => Some(super::net::L4CsumKind::Udp),
                _ => None,
            },
            tso_mss: (bits & 4 != 0).then_some((bits >> 16) as u16),
            vlan_tag: (bits & 8 != 0).then_some((bits >> 32) as u16),
            more: bits & 16 != 0,
        };
        tx_inner(token, frame, len, meta)
    }
    extern "C" fn pm(token: u64, event: u32) -> i32 {
        let Some(device) = lookup(token) else {
            return -19;
        };
        let Some(_busy) = enter(&device.polling) else {
            return -16;
        };
        let rc = device.nic.power_event(event);
        if event == 1 || event & 0x100 != 0 {
            let carrier = device.nic.link_up();
            // SAFETY: same live device binding as the pinned PM callback.
            let _ = unsafe { ffi::narf_netif_set_link(token, device.ifindex, u32::from(carrier)) };
            device.carrier.store(carrier, Ordering::Release);
            *device.reported_link.lock() = None;
        }
        rc
    }
    /// `narf_register_device_pm`: suspend is event 1 and resume 2. The kernel
    /// calls again in a millisecond when this answers 1.
    extern "C" fn sleep(token: u64, event: u32, _arg: u32) -> i32 {
        let Some(device) = lookup(token) else {
            return -19;
        };
        if event != 1 && event != 2 {
            return 0;
        }
        let (Some(_poll), Some(_drain), Some(_tx)) = (
            enter(&device.polling),
            enter(&device.draining),
            enter(&device.transmitting),
        ) else {
            return 1;
        };
        let suspend = event == 1;
        if device.asleep.load(Ordering::Acquire) == suspend {
            return 0;
        }
        if device.nic.failed() {
            // It has nothing to stop, and stays down.
            device.asleep.store(false, Ordering::Release);
            return 0;
        }
        let queued = device.nic.tx_ring_len().is_some();
        let rc = if suspend {
            if queued && tx_quiesce(token).is_err() {
                return -5;
            }
            device.asleep.store(true, Ordering::Release);
            device.nic.suspend();
            // SAFETY: owner/device/ifindex are validated by the KABI.
            let _ = unsafe { ffi::narf_netif_set_link(token, device.ifindex, 0) };
            device.carrier.store(false, Ordering::Release);
            if queued {
                let _ = tx_suspend(token);
            }
            0
        } else {
            let resumed = device.nic.resume();
            if queued {
                let _ = tx_reset(token, resumed.is_ok());
            }
            device.asleep.store(false, Ordering::Release);
            resumed.err().unwrap_or(0)
        };
        // The next poll reports the link anew.
        *device.reported_link.lock() = None;
        rc
    }
    extern "C" fn tx(token: u64, frame: *const u8, len: usize) -> i32 {
        tx_inner(token, frame, len, super::net::TxMeta::plain())
    }
    fn tx_inner(token: u64, frame: *const u8, len: usize, meta: super::net::TxMeta) -> i32 {
        if frame.is_null() || !(14..=16384).contains(&len) {
            return -22;
        }
        let Some(device) = lookup(token) else {
            return -19;
        };
        let _busy = if device.nic.tx_ring_len().is_none() {
            let Some(busy) = enter(&device.transmitting) else {
                return -11;
            };
            Some(busy)
        } else {
            None
        };
        if device.asleep.load(Ordering::Acquire) {
            return -100;
        }
        if device.nic.failed() {
            return -5;
        }
        if !device.nic.link_up() {
            return -100;
        }
        // SAFETY: KABI TX callback supplies exactly len readable bytes.
        match device
            .nic
            // SAFETY: the synchronous TX upcall supplies len readable bytes for this call.
            .transmit_meta(unsafe { core::slice::from_raw_parts(frame, len) }, meta)
        {
            Ok(()) => 0,
            Err(error) => error,
        }
    }
    extern "C" fn poll(token: u64) -> i32 {
        let Some(device) = lookup(token) else {
            return -19;
        };
        let Some(_busy) = enter(&device.polling) else {
            return 0;
        };
        if device.asleep.load(Ordering::Acquire) {
            return 0;
        }
        device.nic.mask_irq();
        if device.nic.failed() {
            if device.nic.tx_ring_len().is_some() {
                let _ = tx_quiesce(token);
                let _ = tx_reset(token, false);
            }
            narf_module_rt::printkln!(
                "module-net: ifindex={} device failed; stopping poller",
                device.ifindex
            );
            // SAFETY: owner/device/ifindex are validated by the KABI.
            let _ = unsafe { ffi::narf_netif_set_link(token, device.ifindex, 0) };
            return -5;
        }
        let more = device.nic.poll_budget();
        let carrier = device.nic.link_up();
        let (speed, duplex) = device.nic.link_details();
        let link = (carrier, speed, duplex);
        if *device.reported_link.lock() == Some(link) {
            return i32::from(more || device.nic.rearm_irq());
        }
        // SAFETY: KABI validates the interface against this device and owner.
        let result = unsafe {
            ffi::narf_netif_set_link_info(token, device.ifindex, u32::from(carrier), speed, duplex)
        };
        if result == 0 {
            *device.reported_link.lock() = Some(link);
        }
        if result == 0 && device.carrier.swap(carrier, Ordering::Relaxed) != carrier {
            narf_module_rt::printkln!(
                "module-net: ifindex={} carrier {}",
                device.ifindex,
                if carrier { "up" } else { "down" }
            );
        }
        i32::from(more || device.nic.rearm_irq())
    }
    extern "C" fn drain(token: u64) -> i32 {
        let Some(device) = lookup(token) else {
            return 0;
        };
        let Some(_guard) = enter(&device.draining) else {
            return 0;
        };
        if device.asleep.load(Ordering::Acquire) || device.nic.failed() {
            return 0;
        }
        i32::from(device.nic.drain_rx())
    }
    #[allow(dead_code)] // Shared with modules that have not opted into queued TX.
    pub fn tx_complete(token: u64, packets: u32, bytes: u64) -> Result<(), i32> {
        let device = lookup(token).ok_or(-19)?;
        // SAFETY: FIFO batch from this device, outside the driver lock.
        result(unsafe { ffi::narf_netif_tx_complete(token, device.ifindex, packets, bytes) })
    }
    #[allow(dead_code)] // Shared with modules that have not opted into queued TX.
    pub fn tx_quiesce(token: u64) -> Result<(), i32> {
        let device = lookup(token).ok_or(-19)?;
        // SAFETY: poll context with no ring lock held.
        result(unsafe { ffi::narf_netif_tx_quiesce(token, device.ifindex) })
    }
    #[allow(dead_code)] // Shared with modules that have not opted into queued TX.
    pub fn tx_reset(token: u64, running: bool) -> Result<(), i32> {
        let device = lookup(token).ok_or(-19)?;
        // SAFETY: caller has quiesced admissions and completed recovery.
        result(unsafe { ffi::narf_netif_tx_reset(token, device.ifindex, u32::from(running)) })
    }
    #[allow(dead_code)]
    pub fn tx_suspend(token: u64) -> Result<(), i32> {
        let device = lookup(token).ok_or(-19)?;
        // SAFETY: PM quiesced admissions and confirmed descriptor reset.
        result(unsafe { ffi::narf_netif_tx_reset(token, device.ifindex, 2) })
    }
    pub fn deliver(token: u64, frame: &mut [u8]) {
        let Some(device) = lookup(token) else {
            return;
        };
        // SAFETY: frame is live and writable throughout the synchronous copy.
        let _ =
            unsafe { ffi::narf_netif_rx(token, device.ifindex, frame.as_mut_ptr(), frame.len()) };
    }
}
