// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.
//! Shared AMD kernel queue storage. CPU pointers and GPU addresses are separate.
//! The VRAM allocator uses only the device owner's excluded, CPU-visible pool;
//! it never substitutes a DMA address for an unmapped GPU virtual address.
use crate::amdgpu_dma::alloc_coherent;
use crate::amdgpu_vm::HdpFlush;
use crate::amdgpu_vram::{Pool, Reservation};
use alloc::sync::Arc;
use narf_driver_runtime::{DmaBuffer, DomainId};

#[derive(Clone, Debug)]
pub(crate) enum Allocator {
    /// Existing callers must establish their system-memory GPU mappings.
    Coherent,
    Vram {
        pool: Pool,
        hdp: Arc<dyn HdpFlush>,
    },
}
impl Allocator {
    pub(crate) fn vram(pool: &Pool, hdp: impl HdpFlush + 'static) -> Self {
        Self::Vram {
            pool: pool.clone(),
            hdp: Arc::new(hdp),
        }
    }
    pub(crate) fn allocate(&self, bytes: usize) -> Result<Memory, ()> {
        match self {
            Self::Coherent => alloc_coherent(bytes, DomainId::DRIVER_0)
                .map(Memory::Coherent)
                .map_err(|_| ()),
            Self::Vram { pool, hdp } => {
                let rounded = (bytes as u64).checked_add(4095).ok_or(())? & !4095;
                if rounded == 0 {
                    return Err(());
                }
                let mut reservation = pool.reserve_aligned(rounded, 4096).map_err(|_| ())?;
                // Queue constructors may expose addresses to several engines.
                // Quarantine from allocation: partial construction/cancellation
                // must never return a possibly published page to another owner.
                reservation.publish();
                Ok(Memory::Vram {
                    reservation,
                    hdp: hdp.clone(),
                })
            }
        }
    }
}
#[derive(Debug)]
pub(crate) enum Memory {
    Coherent(DmaBuffer),
    Vram {
        reservation: Reservation,
        hdp: Arc<dyn HdpFlush>,
    },
}
impl From<DmaBuffer> for Memory {
    fn from(value: DmaBuffer) -> Self {
        Self::Coherent(value)
    }
}
impl Memory {
    pub(crate) fn gpu_address(&self) -> u64 {
        match self {
            Self::Coherent(b) => b.dma_addr().raw(),
            Self::Vram { reservation, .. } => reservation.address(),
        }
    }
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Coherent(b) => b.len(),
            Self::Vram { reservation, .. } => reservation.size() as usize,
        }
    }
    pub(crate) fn cpu_ptr_at<T>(&self, offset: u64) -> *const T {
        assert!(offset
            .checked_add(core::mem::size_of::<T>() as u64)
            .is_some_and(|end| end <= self.len() as u64));
        match self {
            Self::Coherent(b) => b.cpu_ptr_at::<T>(offset),
            Self::Vram { reservation, .. } => (reservation.mapping().virt + offset) as *const T,
        }
    }
    pub(crate) fn cpu_mut_ptr_at<T>(&self, offset: u64) -> *mut T {
        self.cpu_ptr_at::<T>(offset).cast_mut()
    }
    /// Order CPU stores, drain WC writes and flush HDP under current authority
    /// before a GPU fetch is announced. Coherent RAM retains its prior policy.
    pub(crate) fn flush(&self) -> Result<(), narf_filesystem::FsError> {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        if let Self::Vram { hdp, .. } = self {
            hdp.flush()?;
        }
        Ok(())
    }
    pub(crate) fn is_vram(&self) -> bool {
        matches!(self, Self::Vram { .. })
    }
}
#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};
    #[derive(Debug)]
    struct Flush {
        count: Arc<AtomicUsize>,
        valid: Arc<AtomicBool>,
    }
    impl HdpFlush for Flush {
        fn flush(&self) -> Result<(), narf_filesystem::FsError> {
            if !self.valid.load(Ordering::Acquire) {
                return Err(narf_filesystem::FsError::NoDevice);
            }
            self.count.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }
    fn vram_queues_keep_gpu_addresses_visibility_and_quarantine() -> TestResult {
        let backing = crate::amdgpu_dma::alloc_coherent(2 << 20, DomainId::DRIVER_0).unwrap();
        let map = narf_bus::MmioRegion {
            phys: narf_memory::PhysAddr::new(backing.dma_addr().raw()),
            virt: backing.cpu_ptr_at::<u8>(0) as u64,
            len: backing.len() as u64,
            kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
        };
        let gpu = 0x80_01000000;
        // SAFETY: model has exclusive backing, no hardware engines or aliases.
        let pool = unsafe { Pool::from_owned_range(map, gpu) }.unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let valid = Arc::new(AtomicBool::new(true));
        let allocator = Allocator::vram(
            &pool,
            Flush {
                count: count.clone(),
                valid: valid.clone(),
            },
        );
        let start = pool.available();
        let gfx = crate::amdgpu_gfx::GfxContext::new_with_allocator(0, &allocator).unwrap();
        let compute =
            crate::amdgpu_gfx::ComputeContext::new_with_allocator(0, 0, 0, 0, &allocator).unwrap();
        let mes = crate::amdgpu_mes::MesQueue::new_with_allocator(16, 0x16, &allocator).unwrap();
        if !gfx.uses_vram()
            || !compute.uses_vram()
            || !mes.uses_vram()
            || gfx.ring_phys() != gpu
            || gfx.mqd_phys() < gpu
            || compute.mqd_phys() < gpu
            || mes.mqd_phys() < gpu
        {
            return TestResult::Fail("kernel queues escaped their GPU-visible VRAM pool");
        }
        let writeback = allocator.allocate(4096).unwrap();
        let address = writeback.gpu_address();
        // CPU mapping must resolve to backing at the same allocation offset.
        if writeback.cpu_ptr_at::<u32>(0) as u64 != map.virt + address - gpu {
            return TestResult::Fail("GPU address confused with CPU pointer");
        }
        writeback.flush().unwrap();
        if count.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("HDP flush omitted");
        }
        valid.store(false, Ordering::Release);
        if writeback.flush().is_ok() {
            return TestResult::Fail("invalid HDP authority accepted");
        }
        let used = start - pool.available();
        drop((gfx, compute, mes, writeback, allocator));
        if pool.retired() != used || pool.available() != start - used {
            return TestResult::Fail("published queue storage recycled without reset");
        }
        // SAFETY: accounting model only; all CPU references have ended.
        unsafe {
            pool.reclaim_retired();
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/kernel-memory",
        vram_queues_keep_gpu_addresses_visibility_and_quarantine
    );
}
