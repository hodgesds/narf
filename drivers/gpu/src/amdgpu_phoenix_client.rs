//! Retained GC11.0.1 kernel queues behind the common GFX11 client submitter.
//!
//! Boot transfers the original tested queues exactly once. Client job/VM
//! writebacks are fresh slots, separate from boot and publication probes.
//! Like Linux, a job takes no GFXOFF reference: it writes ring memory and
//! rings the doorbell, which wakes GFX, and the CPU never touches a GC
//! register on this path. Withdrawal closes the doorbells under the queue
//! lock; it never turns an error into physical retirement.
use crate::amdgpu_kernel_memory::Memory;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_arch::barrier::dma_rmb;
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::amdgpu::AmdGpu;
use crate::amdgpu_discovery as ip;
use crate::amdgpu_gfx::{ComputeContext, GfxContext};
use crate::amdgpu_gfx11_submit::{
    self as submit, Error, Gfx11Die, Gfx11Layout, HdpFlush, Ring, RingBackend, SubmitterConfig,
};
use crate::amdgpu_mes::MesMapLegacyQueueArgs;
use crate::amdgpu_psp_ring::bank;

/// Local ring allocation order: GFX, compute. Firmware owns invalidators
/// 2/3/5; the CPU GART owner uses 17. Linux allocates the lowest available
/// bits of 0x1fff3 (amdgpu_gmc_allocate_vm_inv_eng); these two consume 0/1.
const INV_ENGINES: [u32; 2] = [0, 1];
static EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
fn next_epoch() -> Result<u64, Error> {
    EPOCH
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            (old < 0x07ff_ffff).then_some(old + 1)
        })
        .map(|old| old + 1)
        .map_err(|_| Error::NoDevice)
}
static SERVICE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const PROBE: u32 = 0x7068_7831;
const PROBE_NS: u64 = 1_000_000_000;

/// Only the exact Phoenix owner can supply this register layout. HDP5.2
/// has NO invalidate_hdp callback (hdp_v5_2_funcs); writing HDP5.0's 0xd1
/// here would touch a different register.
pub(crate) fn config(gpu: &AmdGpu) -> Result<SubmitterConfig, Error> {
    crate::amdgpu_phoenix_firmware::check_device(gpu).map_err(|_| Error::NoDevice)?;
    let dword = |id, versions: &[(u8, u8, u8)], index, last| {
        bank(gpu, id, versions, index, last)
            .ok()
            .and_then(|b| u32::try_from(b / 4).ok())
            .ok_or(Error::Invalid)
    };
    let gc_base = dword(ip::HW_ID_GC, &[(11, 0, 1)], 0, 0x20e8)?;
    let gc_base_1 = dword(ip::HW_ID_GC, &[(11, 0, 1)], 1, 0x19a3)?;
    let oss_base = dword(ip::HW_ID_OSSSYS, &[(6, 0, 0), (6, 0, 1)], 0, 15)?;
    let nbio = dword(ip::HW_ID_NBIF, &[(7, 7, 0), (7, 7, 1)], 2, 0x107)?;
    dword(ip::HW_ID_HDP, &[(5, 2, 1)], 0, 0)?;
    let gc = gpu.gc_info.ok_or(Error::Invalid)?;
    crate::amdgpu_gfx11_topology::Limits::from_gc(&gc).map_err(|_| Error::Invalid)?;
    Ok(SubmitterConfig {
        die: Gfx11Die::Phoenix,
        layout: Gfx11Layout {
            gc_base,
            gc_base_1,
            oss_base,
            // nbio_v7_7_get_hdp_flush_{req,done}_offset and CP0/CP2 masks.
            hdp_flush: HdpFlush {
                req: nbio + 0x106,
                done: nbio + 0x107,
                gfx_mask: 1,
                compute_mask: 4,
            },
            hdp_read_cache_invalidate: None,
        },
        inv_engines: INV_ENGINES,
        client_vmids: submit::CLIENT_VMIDS,
        gc: Some(gc),
    })
}

struct Queues {
    gfx: GfxContext,
    compute: ComputeContext,
}
/// The coordinator retains this Arc even after client withdrawal or failed
/// publication. Its original rings, descriptors, EOP and all DMA writebacks
/// stay owned until the same GPU lifetime has been reset and retired.
pub(crate) struct Backend {
    queues: IrqSafeSpinLock<Queues>,
    writeback: Memory,
    bar2: MmioRegion,
    authority: Cap<BusDeviceCap, Write>,
    stopped: AtomicBool,
}
impl core::fmt::Debug for Backend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PhoenixClientQueues")
            .field("stopped", &self.stopped.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}
struct Op<F>(F);
impl<T, F: FnOnce() -> T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}
fn offset(ring: Ring, vm: bool) -> Option<u64> {
    match ring {
        Ring::Gfx => Some(u64::from(vm) * 8),
        Ring::Compute => Some(16 + u64::from(vm) * 8),
        Ring::GfxSecondary => None,
    }
}
impl Backend {
    /// # Safety
    /// Original, verified queues of this GPU; caller retains the returned
    /// Arc until reset. writeback is a fresh, exclusive
    /// coherent page. bar2 is the GPU's permanent, exclusive doorbell map.
    pub(crate) unsafe fn new(
        gfx: GfxContext,
        compute: ComputeContext,
        writeback: impl Into<Memory>,
        bar2: MmioRegion,
        authority: Cap<BusDeviceCap, Write>,
    ) -> narf_lib::tcb_arena::TcbArc<Self> {
        narf_lib::tcb_arena::TcbArc::new(Self {
            queues: IrqSafeSpinLock::new(Queues { gfx, compute }),
            writeback: writeback.into(),
            bar2,
            authority,
            stopped: AtomicBool::new(false),
        })
    }
    pub(crate) fn stop(&self) {
        let _queues = self.queues.lock();
        self.stopped.store(true, Ordering::Release);
    }
    /// What names `ring`'s queue to MES.
    pub(crate) fn legacy_queue(&self, ring: Ring) -> Option<MesMapLegacyQueueArgs> {
        let queues = self.queues.lock();
        match ring {
            Ring::Gfx => Some(queues.gfx.map_legacy_args(0, 0)),
            Ring::Compute => Some(queues.compute.map_legacy_args()),
            Ring::GfxSecondary => None,
        }
    }
    /// Make `ring` accept packets again after its queue was reset. MES keeps
    /// the graphics ring where it is. The compute ring starts from its first
    /// descriptor (`amdgpu_gfx_mqd_reset_restore`).
    ///
    /// # Safety
    /// The queue was just reset, and the compute queue is unmapped too.
    pub(crate) unsafe fn restore(&self, ring: Ring) -> Result<(), Error> {
        self.authority
            .invoke(Op(|| {
                let mut queues = self.queues.lock();
                match ring {
                    Ring::Gfx => {
                        queues.gfx.skip_unread();
                        Ok(())
                    }
                    Ring::Compute => {
                        // SAFETY: forwarded.
                        unsafe { queues.compute.restore() }.map_err(|_| Error::NoDevice)
                    }
                    Ring::GfxSecondary => Err(Error::NoDevice),
                }
            }))
            .map_err(|_| Error::NoDevice)?
    }
    fn sample(&self, at: u64) -> Option<u32> {
        self.authority
            .invoke(Op(|| {
                let _queues = self.queues.lock();
                if self.stopped.load(Ordering::Acquire) {
                    return None;
                }
                // SAFETY: fixed slots in the owned coherent page; only the CP
                // writes once published. A read does not retire any resource.
                let v = unsafe { core::ptr::read_volatile(self.writeback.cpu_ptr_at::<u32>(at)) };
                dma_rmb();
                Some(v)
            }))
            .ok()
            .flatten()
    }
    /// Prove the exact production frame path (HDP handshake, context setup,
    /// RELEASE_MEM and dedicated VM writeback) on both retained queues.
    /// Probe slots never alias the job counters, which must still start at 0.
    pub(crate) async fn prove(&self, config: SubmitterConfig) -> Result<(), Error> {
        for (id, ring) in [Ring::Gfx, Ring::Compute].into_iter().enumerate() {
            let base = self.writeback.gpu_address() + 64 + id as u64 * 16;
            let frame = submit::Frame {
                gfx: ring == Ring::Gfx,
                engine: config.inv_engines[id],
                sync: None,
                flush: None,
                pasid_map: None,
                vm_fence: Some((base + 8, PROBE)),
                vmid: 0,
                context_switch: true,
                gds_max_wave_id: None,
                ibs: &[],
                fence: base,
                seq: PROBE,
                user_fence: None,
                gart_flush: None,
            };
            let words =
                submit::encode_cp(&config.layout, &submit::gfxhub_regs(config.die), &frame)?;
            self.emit(ring, &words)?;
        }
        let deadline = narf_time::Deadline::after_ns(PROBE_NS);
        loop {
            let mut complete = true;
            for at in [64, 72, 80, 88] {
                complete &= self.sample(at).ok_or(Error::NoDevice)? == PROBE;
            }
            if complete {
                return Ok(());
            }
            if deadline.expired() {
                return Err(Error::Busy);
            }
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    }
}
impl RingBackend for Backend {
    fn withdraw(&self) {
        self.stop();
    }
    fn diagnose_timeout(&self, ring: Ring, sequence: u32, vmid: u8) {
        use core::fmt::Write as _;
        let _ = self.authority.invoke(Op(|| {
            let queues = self.queues.lock();
            let (Some(job), Some(vm)) = (offset(ring, false), offset(ring, true)) else {
                return;
            };
            // SAFETY: fixed aligned slots in the retained coherent page,
            // under live device authority and exclusive queue observation.
            let (completed, vm_completed) = unsafe {
                (
                    core::ptr::read_volatile(self.writeback.cpu_ptr_at::<u32>(job)),
                    core::ptr::read_volatile(self.writeback.cpu_ptr_at::<u32>(vm)),
                )
            };
            dma_rmb();
            let _ = writeln!(narf_console::Writer,
                "amdgpu: Phoenix client timeout {ring:?} vmid={vmid} expected={sequence} job={completed} vm={vm_completed} job_addr={:#x} vm_addr={:#x}; retained startup queue follows",
                self.writeback.gpu_address() + job, self.writeback.gpu_address() + vm);
            // These queue-owned snapshots also show producer/consumer,
            // MQD and the separate retained startup fence, never retirement.
            match ring {
                Ring::Gfx => queues.gfx.diagnose(),
                Ring::Compute => queues.compute.diagnose(),
                Ring::GfxSecondary => {}
            }
        }));
    }
    fn fence_address(&self, ring: Ring) -> Option<u64> {
        offset(ring, false).map(|o| self.writeback.gpu_address() + o)
    }
    fn vm_fence_address(&self, ring: Ring) -> Option<u64> {
        offset(ring, true).map(|o| self.writeback.gpu_address() + o)
    }
    fn emit(&self, ring: Ring, words: &[u32]) -> Result<(), Error> {
        if words.is_empty() {
            return Err(Error::Invalid);
        }
        self.authority
            .invoke(Op(|| {
                let mut queues = self.queues.lock();
                if self.stopped.load(Ordering::Acquire) {
                    return Err(Error::NoDevice);
                }
                // SAFETY: this lock owns both original, mapped queues. Current
                // capability covers the coherent ring/shadow stores and BAR2.
                let result = unsafe {
                    match ring {
                        Ring::Gfx => queues.gfx.emit_packets(words, &self.bar2),
                        Ring::Compute => queues.compute.emit_packets(words, &self.bar2),
                        Ring::GfxSecondary => return Err(Error::NoDevice),
                    }
                };
                result.map_err(|e| match e {
                    crate::amdgpu_ring::RingError::Full => Error::Busy,
                    _ => Error::Invalid,
                })
            }))
            .map_err(|_| Error::NoDevice)?
    }
    fn force_completion(&self, ring: Ring, seq: u32) {
        let _ = self.authority.invoke(Op(|| {
            let _queues = self.queues.lock();
            if self.stopped.load(Ordering::Acquire) {
                return;
            }
            for at in [false, true].into_iter().filter_map(|vm| offset(ring, vm)) {
                // SAFETY: fixed aligned slots in the owned coherent page. The
                // caller reset the queue that wrote them.
                unsafe {
                    core::ptr::write_volatile(self.writeback.cpu_mut_ptr_at::<u32>(at), seq);
                }
            }
            // Later jobs on the ring wait for the slot with the CP. A failed
            // flush means a lost device, which the next sample reports.
            let _ = self.writeback.flush();
        }));
    }
    fn completed(&self, ring: Ring) -> Option<u32> {
        self.sample(offset(ring, false)?)
    }
    fn vm_completed(&self, ring: Ring) -> Option<u32> {
        self.sample(offset(ring, true)?)
    }
}

/// The registered card for the bound, exact Phoenix PCI identity.
pub(crate) fn drm_card() -> Option<u32> {
    let device = crate::amdgpu::pci_device()?;
    if !matches!(
        device.id.device,
        crate::amdgpu::PHOENIX1 | crate::amdgpu::PHOENIX2 | crate::amdgpu::PHOENIX_HAWKPOINT1
    ) || device.id.vendor != crate::amdgpu::AMD_VENDOR
    {
        return None;
    }
    (0..crate::drm_registry::count() as u32).find(|&card| {
        crate::drm_registry::driver_name(card) == Some("amdgpu")
            && crate::drm_registry::pci_id(card) == Some((device.id.vendor, device.id.device))
    })
}

fn ensure_card() -> Option<u32> {
    if let Some(card) = drm_card() {
        return Some(card);
    }
    let device = crate::amdgpu::pci_device()?;
    let vbios = crate::amdgpu::with_controller(|gpu| gpu.vbios.as_ref().and_then(|v| v.version()))
        .flatten();
    let name = alloc::format!("card{}", crate::drm_registry::count());
    Some(crate::drm_registry::register_drm_card_with_state(
        narf_lib::sync::shared_arc(crate::drm_devfs_bridge::AmdgpuCard::new(
            name,
            device.id.vendor,
            device.id.device,
            device.id.subsystem_vendor,
            device.id.subsystem_id,
            vbios,
        )),
        crate::drm::card::Card::new("amdgpu", "NARF Phoenix native GPU", (3, 64, 0)),
    ))
}

/// Close the old service before any reset. Existing queues and PASIDs stay
/// quarantined; a later lifetime's complete drains may retire stale IVs.
pub(crate) fn stop_service() {
    SERVICE.store(0, Ordering::Release);
}
fn start_service(
    epoch: u64,
    card: u32,
    engine: &narf_lib::tcb_arena::TcbArc<submit::Navi31Submitter>,
) {
    SERVICE.store(epoch, Ordering::Release);
    crate::amdgpu_vmid::track_ih_drains(true);
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(engine);
    // Declared DRIVER_2 (#4011 S4): card registration
    // (`ensure_card`, heap/table registration in `register`) is
    // the FRAME bind phase and completes before this service
    // spawns. BOs are created in syscall context in the TCB
    // arena, so they escape safely; the service touches GPU
    // client state in DRIVER_2 and completions/fences cross by
    // value/atomic.
    narf_scheduler::spawn_in_domain(
        async move {
            loop {
                if SERVICE.load(Ordering::Acquire) != epoch {
                    return;
                }
                let Some(engine) = weak.upgrade() else { return };
                // amdgpu_irq_suspend: the rings are empty, and a vector that
                // comes meanwhile stays in the IH ring until the resume.
                if engine.held() {
                    narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
                    continue;
                }
                let result = {
                    let mut owner = crate::amdgpu_platform::graphics_owner().await;
                    if SERVICE.load(Ordering::Acquire) != epoch {
                        return;
                    }
                    owner
                        .get_phoenix()
                        .ok_or(crate::amdgpu_phoenix_boot::Error::Busy)
                        .and_then(|boot| boot.pump_clients())
                };
                let pumped = match result {
                    Ok(pumped) => pumped,
                    Err(error) => {
                        use core::fmt::Write as _;
                        // A ring in an unknown state needs a reset, whose rebuilt
                        // owner starts its own service. A device that is gone
                        // cannot be reset.
                        let reset =
                            !error.device_lost() && crate::amdgpu_platform::gpu_recovery_enabled();
                        let _ = writeln!(
                            narf_console::Writer,
                            "amdgpu: phoenix IH service failed {error:?}; {}",
                            if reset {
                                "resetting the GPU"
                            } else {
                                "client queues withdrawn"
                            }
                        );
                        if reset {
                            engine.request_reset();
                        } else {
                            submit::Navi31Submitter::unregister(card);
                        }
                        return;
                    }
                };
                for ring in (0..submit::RING_IDS).filter(|&ring| pumped.hung[ring]) {
                    engine.ring_fault(ring);
                }
                if !engine.poll_clients() {
                    return;
                }
                if pumped.pending {
                    narf_scheduler::yield_now().await;
                } else {
                    // Idle: park on the fence change sequence, capped at the
                    // old 1 ms poll so a lost notify still bounds staleness.
                    // Host IH interrupts stay disabled (the owner polls), so
                    // this cap is also the EOP discovery bound until the MSI
                    // route is enabled and hardware-validated.
                    // Captured after this pass's own poll_clients notify, so
                    // only a later submission/EOP wakes the park.
                    crate::amdgpu_fence_navi22::wait_change(
                        crate::amdgpu_fence_navi22::change_sequence(),
                        narf_time::monotonic_ns().saturating_add(1_000_000),
                    )
                    .await;
                }
            }
        },
        narf_lib::id::DomainId::DRIVER_2,
    );
}
/// Publish only after the preamble and production packet probes completed.
/// A failed/cancelled future keeps the backend in the coordinator; it never
/// advertises a submitter or returns queues to the boot path.
pub(crate) async fn register(
    boot: &mut crate::amdgpu_phoenix_boot::PhoenixColdBoot,
) -> Result<u32, Error> {
    let (backend, config, heap) = boot.prepare_clients().map_err(|_| Error::NoDevice)?;
    let epoch = next_epoch()?;
    let mut engine = submit::Navi31Submitter::new_epoch(0, config, backend.clone(), epoch);
    engine.install_preamble(1)?;
    if let Err(error) = backend.prove(config).await {
        backend.stop();
        return Err(error);
    }
    let card = ensure_card().ok_or(Error::NoDevice)?;
    submit::Navi31Submitter::bind_card(&mut engine, card)?;
    crate::amdgpu_gem::register_vram_heap(card, heap.clone());
    // Evictions see every buffer of the card, framebuffer-only ones
    // included, as TTM's LRU does.
    crate::amdgpu_gem::set_lru_eviction(card, true);
    // gmc_v11_0: Phoenix is not is_app_apu; its page tables are placed in
    // CPU-visible framebuffer memory with MC-to-PA translation and HDP flush.
    crate::amdgpu_vm::register_table_heap(
        card,
        crate::amdgpu_vm::TableHeap {
            pool: heap.pool,
            fb_base: heap.fb_base,
            fb_offset: heap.fb_offset,
            hdp: Arc::new(boot.memory().ok_or(Error::NoDevice)?.hdp_flusher()),
        },
    );
    crate::amdgpu_gart::attach(card, boot.memory().and_then(|gmc| gmc.gart_window()));
    boot.enable_client_faults().map_err(|_| Error::NoDevice)?;
    submit::Navi31Submitter::publish(&engine)?;
    start_service(epoch, card, &engine);
    submit::Navi31Submitter::start_watchdog(&engine);
    Ok(card)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_client_tests.rs"]
pub(crate) mod tests;
