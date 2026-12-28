// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! `narf_io` for the module: frame buffers and coherent DMA.
//!
//! Two origins, chosen by the bound transport, never by the caller:
//!
//! - **USB** (and unbound): plain heap memory. No host memory is a DMA
//!   target on USB (the USB KABI copies every transfer), so the buffer's
//!   device address is 0 and every descriptor builder refuses it — the
//!   behaviour the USB datapath has always had here.
//! - **PCI**: mapped coherent DMA (`narf_dma_alloc_mapped`), the Linux
//!   `dma_alloc_coherent` counterpart the PCI rings and descriptors are
//!   programmed with. `alloc_coherent_masked` is PCI-only: a masked
//!   request with no PCI binding fails rather than handing back heap
//!   memory with a fabricated address. Allocation is lazy — binding a
//!   function allocates nothing; only the owner that programs rings does.
//!
//! KABI DMA handles are never reused, and the station allocates a frame
//! buffer per TX/RX frame, so small PCI buffers come from size-class
//! pools carved out of 1 MiB mapped chunks (the `rtl.ko`/`ath11k.ko`
//! scheme) and return to their pool on drop; ring-sized masked
//! allocations go direct and are freed on drop. Every mapped buffer and
//! pool is stamped with its binding generation: a buffer dropped after
//! its binding ended is *not* freed against (or pooled for) a later
//! function — the kernel's teardown, with DMA retained where the owner
//! asked for it (`narf_dma_retain_on_teardown`), owns that memory.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

use super::narf_lib::id::DomainId;
use super::narf_lib::sync::IrqSafeSpinLock;
use super::{binding, binding_current, ffi, Transport};

/// Allocation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

/// A device-visible address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaAddr(u64);

impl DmaAddr {
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// `narf_io::iommu`: KABI mapped DMA is untranslated kernel memory (the
/// kernel does not attach a per-domain IOMMU mapping to it), so from the
/// module's side the mode is `Disabled` and the bus address returned by
/// `narf_dma_alloc_mapped` is the address descriptors are programmed
/// with. The PCI owner's `mode() == PerDomain` refusal therefore does
/// not fire in the module, for the same reason it does not fire built in
/// outside per-domain mode.
pub mod iommu {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum IommuMode {
        Disabled,
        Identity,
        PerDomain,
    }

    pub fn mode() -> IommuMode {
        IommuMode::Disabled
    }
}

const PAGE: usize = 4096;
const MAX_POOLED: usize = 64 * 1024;
const CHUNK: usize = 1 << 20;
/// Size classes: one page doubling to `MAX_POOLED`.
const CLASSES: usize = 5;

#[derive(Clone, Copy)]
struct Block {
    cpu: usize,
    bus: u64,
}

/// Free blocks per class for the pool's generation. A generation change
/// (rebind) empties the pools without freeing: those chunks belong to the
/// previous binding's teardown, never to the new function.
static POOLS: IrqSafeSpinLock<[Vec<Block>; CLASSES]> =
    IrqSafeSpinLock::new([Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()]);
static POOL_GENERATION: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
enum Origin {
    Heap,
    Pooled {
        class: usize,
        dev: u64,
        generation: u64,
    },
    Direct {
        handle: u64,
        dev: u64,
        generation: u64,
    },
}

/// A zeroed host buffer. Like the built-in buffer, its accessors hand out
/// mutable pointers from `&self`, so it owns its block through a raw
/// pointer rather than a borrow-tracked slice.
#[derive(Debug)]
pub struct DmaBuffer {
    ptr: NonNull<u8>,
    bus: u64,
    len: usize,
    origin: Origin,
}

// SAFETY: the buffer is plain memory owned by this value; sharing it across
// CPUs is what the driver's ring protocol already arbitrates, as built in.
unsafe impl Send for DmaBuffer {}
// SAFETY: as above.
unsafe impl Sync for DmaBuffer {}

fn heap(len: usize) -> Result<DmaBuffer, NoMemory> {
    let len = len.max(1);
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| NoMemory)?;
    bytes.resize(len, 0u8);
    let raw = Box::into_raw(bytes.into_boxed_slice());
    // SAFETY: `Box::into_raw` never returns null.
    let ptr = unsafe { NonNull::new_unchecked(raw.cast::<u8>()) };
    Ok(DmaBuffer {
        ptr,
        bus: 0,
        len,
        origin: Origin::Heap,
    })
}

/// One direct mapped allocation: `(handle, cpu, bus, reserved_len)`.
fn mapped(dev: u64, len: usize, addr_bits: u32) -> Result<(u64, usize, u64, usize), NoMemory> {
    let (mut cpu, mut bus, mut got) = (0usize, 0u64, 0usize);
    // SAFETY: the three outputs are live locals.
    let handle =
        unsafe { ffi::narf_dma_alloc_mapped(dev, len, addr_bits, &mut cpu, &mut bus, &mut got) };
    if handle == 0 || cpu == 0 || got < len {
        if handle != 0 {
            // SAFETY: our own allocation, freed exactly once, here.
            let _ = unsafe { ffi::narf_dma_free(dev, handle) };
        }
        return Err(NoMemory);
    }
    Ok((handle, cpu, bus, got))
}

fn pci_binding() -> Option<(u64, u64)> {
    match binding() {
        Some((dev, generation, Transport::Pci)) => Some((dev, generation)),
        _ => None,
    }
}

/// `narf_io::alloc_coherent_masked`: zeroed, wholly at bus addresses
/// `<= mask` (Linux `dma_set_coherent_mask` + `dma_alloc_coherent`).
/// PCI-only, as above; the rtw88 PCI owner asks for the 32-bit mask its
/// descriptors carry.
pub fn alloc_coherent_masked(
    len: usize,
    _domain: DomainId,
    mask: u64,
) -> Result<DmaBuffer, NoMemory> {
    let (dev, generation) = pci_binding().ok_or(NoMemory)?;
    let len = len.max(1);
    // Address bits the mask permits, in the KABI's 32..=64 range. A mask
    // narrower than 32 bits cannot be honoured and is refused, not
    // silently widened.
    let bits = 64 - mask.leading_zeros();
    if bits < 32 {
        return Err(NoMemory);
    }
    let (handle, cpu, bus, _got) = mapped(dev, len, bits.min(64))?;
    if bus.checked_add(len as u64 - 1).is_none_or(|end| end > mask) {
        // SAFETY: our own allocation, freed exactly once, here.
        let _ = unsafe { ffi::narf_dma_free(dev, handle) };
        return Err(NoMemory);
    }
    // SAFETY: `cpu` names `len` bytes of this module's mapped DMA memory,
    // owned by no one else; the kernel already zeroes it, and the owner
    // zeroes again before publishing, as built in.
    unsafe { core::ptr::write_bytes(cpu as *mut u8, 0, len) };
    // SAFETY: `mapped` returned a non-null CPU address.
    let ptr = unsafe { NonNull::new_unchecked(cpu as *mut u8) };
    Ok(DmaBuffer {
        ptr,
        bus,
        len,
        origin: Origin::Direct {
            handle,
            dev,
            generation,
        },
    })
}

/// CPU-only packet storage; the module network bridge copies bytes.
pub fn alloc_staging(len: usize, _domain: DomainId) -> Result<DmaBuffer, NoMemory> {
    heap(len)
}

/// `narf_io::alloc_coherent`: `len` zeroed bytes (at least one). Heap on
/// USB, pooled mapped DMA on PCI (see the module docs).
pub fn alloc_coherent(len: usize, _domain: DomainId) -> Result<DmaBuffer, NoMemory> {
    let Some((dev, generation)) = pci_binding() else {
        return heap(len);
    };
    let len = len.max(1);
    let size = len.next_power_of_two().max(PAGE);
    if size > MAX_POOLED {
        // Larger than any pool class: direct, unrestricted addresses.
        return alloc_coherent_masked(len, _domain, u64::MAX);
    }
    let class = (size / PAGE).trailing_zeros() as usize;
    let block = {
        let mut pools = POOLS.lock();
        if POOL_GENERATION.load(Ordering::Acquire) != generation {
            // A previous binding's chunks: forget them, do not free or
            // reuse them under this function.
            for pool in pools.iter_mut() {
                pool.clear();
            }
            POOL_GENERATION.store(generation, Ordering::Release);
        }
        pools[class].pop()
    };
    let block = match block {
        Some(block) => block,
        None => {
            // The chunk's handle lives as long as the binding: teardown
            // releases it with every other module DMA allocation (or
            // retains it, where the owner asked for retention).
            let (_handle, cpu, bus, got) = mapped(dev, CHUNK, 64)?;
            let mut pools = POOLS.lock();
            if POOL_GENERATION.load(Ordering::Acquire) == generation {
                let free = &mut pools[class];
                for i in 1..got / size {
                    free.push(Block {
                        cpu: cpu + i * size,
                        bus: bus + (i * size) as u64,
                    });
                }
            }
            Block { cpu, bus }
        }
    };
    // SAFETY: `block` names `size` bytes of this binding's mapped DMA
    // memory, owned by no one else until it returns to the pool.
    unsafe { core::ptr::write_bytes(block.cpu as *mut u8, 0, size) };
    // SAFETY: pool blocks come from `mapped`'s non-null CPU address.
    let ptr = unsafe { NonNull::new_unchecked(block.cpu as *mut u8) };
    Ok(DmaBuffer {
        ptr,
        bus: block.bus,
        len,
        origin: Origin::Pooled {
            class,
            dev,
            generation,
        },
    })
}

impl DmaBuffer {
    /// The device-visible address: 0 for heap (USB) buffers, which every
    /// descriptor builder refuses; the mapped bus address on PCI.
    pub fn dma_addr(&self) -> DmaAddr {
        DmaAddr(self.bus)
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Cache maintenance for a device range. KABI mapped DMA is coherent
    /// (`narf_pci_prepare_probe` clears No Snoop), so only the ordering of
    /// the CPU's accesses against the device's is needed; heap memory
    /// needs nothing.
    pub fn sync(&self, _offset: usize, _len: usize) {
        if !matches!(self.origin, Origin::Heap) {
            core::sync::atomic::fence(Ordering::SeqCst);
        }
    }
    pub fn cpu_ptr_at<T>(&self, offset: u64) -> *const T {
        self.ptr
            .as_ptr()
            .wrapping_add(offset as usize)
            .cast_const()
            .cast()
    }
    pub fn cpu_mut_ptr_at<T>(&self, offset: u64) -> *mut T {
        self.ptr.as_ptr().wrapping_add(offset as usize).cast()
    }
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` names `len` initialised bytes owned by this buffer.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above; `&mut self` makes the borrow unique.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        match self.origin {
            Origin::Heap => {
                let slice = core::ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len);
                // SAFETY: `ptr`/`len` came from `Box::into_raw` of a `[u8]`
                // of this length and are freed exactly once, here.
                drop(unsafe { Box::from_raw(slice) });
            }
            Origin::Pooled {
                class,
                dev,
                generation,
            } => {
                // Only a buffer of the live binding returns to its pool; a
                // stale one is left to its own binding's teardown.
                if binding_current(dev, generation)
                    && POOL_GENERATION.load(Ordering::Acquire) == generation
                {
                    POOLS.lock()[class].push(Block {
                        cpu: self.ptr.as_ptr() as usize,
                        bus: self.bus,
                    });
                }
            }
            Origin::Direct {
                handle,
                dev,
                generation,
            } => {
                // Free only against the binding that allocated it. After
                // an unbind/unload the kernel has already released or
                // retained the allocation; freeing here could name a
                // later function's handle.
                if binding_current(dev, generation) {
                    // SAFETY: our own allocation, freed exactly once, here.
                    let _ = unsafe { ffi::narf_dma_free(dev, handle) };
                }
            }
        }
    }
}
