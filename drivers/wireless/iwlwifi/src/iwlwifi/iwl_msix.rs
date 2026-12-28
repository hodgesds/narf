// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! AX210/Bz/Sc MSI-X routing and interrupt lifetime.
//! Linux iwl-csr.h and pcie/gen1_2/trans.c: RX IVAR is separate from
//! non-RX IVAR; bit 7 means NON_AUTO_CLEAR, not "valid". Live routing
//! is the single-vector layout (RX entry 0, non-RX entry 1, one host
//! vector); [`QueueVectorPlan`] also carries the Linux per-queue
//! layout for the #2998 programme, selected only once per-queue
//! servicing exists.

use super::transport::IwlMmio;
#[cfg(feature = "builtin")]
use alloc::boxed::Box;
#[cfg(feature = "builtin")]
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
#[cfg(feature = "builtin")]
use narf_lib::sync::IrqSafeSpinLock;

pub const CSR_MSIX_FH_INT_CAUSES_AD: u32 = 0x2800;
pub const CSR_MSIX_FH_INT_MASK_AD: u32 = 0x2804;
pub const CSR_MSIX_HW_INT_CAUSES_AD: u32 = 0x2808;
pub const CSR_MSIX_HW_INT_MASK_AD: u32 = 0x280c;
pub const CSR_MSIX_AUTOMASK_ST_AD: u32 = 0x2810;
pub const CSR_MSIX_RX_IVAR_AD_REG: u32 = 0x2880;
pub const CSR_MSIX_IVAR_AD_REG: u32 = 0x2890;
pub const VECTOR_RX_ALIVE: u8 = 0;
pub const VECTOR_TX: u8 = 1;
// Retained for the separate Gen2 probe's table reservation.
pub const VECTOR_ERR: u8 = 2;
const FH_ENABLED: u32 = 1 | (1 << 16) | (1 << 17) | (1 << 19) | (1 << 21);
const HW_COMMON: u32 =
    0xf | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 26) | (1 << 27) | (1 << 29) | (1 << 30);

/// MSI-X FH cause mask for the RX data queues (Q0..Q15).
/// Linux `MSIX_FH_INT_CAUSES_DATA_QUEUE` (`iwl-csr.h:626`).
pub const MSIX_FH_INT_CAUSES_DATA_QUEUE: u32 = 0xffff;
/// MSI-X HW cause bit for the periodic interrupt. Linux
/// `MSIX_HW_INT_CAUSES_REG_PERIODIC` (`iwl-csr.h:640`). Already
/// unmasked via `HW_COMMON` bit 8 and routed to the non-RX vector
/// by `configure`, like Linux's `causes_list_common`.
pub const MSIX_HW_INT_CAUSES_REG_PERIODIC: u32 = 1 << 8;

pub fn set_ivar(mmio: &mut impl IwlMmio, base: u32, index: u8, vector: u8) {
    let offset = base + u32::from(index & !3);
    let shift = u32::from(index & 3) * 8;
    let old = mmio.read(offset);
    mmio.write(
        offset,
        (old & !(0xff << shift)) | (u32::from(vector | 0x80) << shift),
    );
}

pub fn program_default_causes(mmio: &mut impl IwlMmio) {
    configure(mmio, false);
}

fn configure(mmio: &mut impl IwlMmio, bz: bool) {
    // Queue 0 plus the non-RX causes, in today's single layout; the
    // additional queues are routed by `program_additional_receive_queues`
    // once their count is known.
    let Some(plan) = QueueVectorPlan::single(1) else {
        return;
    };
    mask(mmio);
    mmio.write(CSR_MSIX_FH_INT_CAUSES_AD, u32::MAX);
    mmio.write(CSR_MSIX_HW_INT_CAUSES_AD, u32::MAX);
    set_ivar(
        mmio,
        CSR_MSIX_RX_IVAR_AD_REG,
        0,
        plan.rx_entry(0).unwrap_or(0),
    );
    for bit in [16, 17, 19, 21] {
        set_ivar(mmio, CSR_MSIX_IVAR_AD_REG, bit - 16, plan.non_rx_entry());
    }
    let hw = HW_COMMON | (1 << if bz { 5 } else { 25 });
    for bit in 0..32 {
        if hw & (1 << bit) != 0 {
            set_ivar(mmio, CSR_MSIX_IVAR_AD_REG, bit + 16, plan.non_rx_entry());
        }
    }
    mmio.write(CSR_MSIX_FH_INT_MASK_AD, !FH_ENABLED);
    mmio.write(CSR_MSIX_HW_INT_MASK_AD, !hw);
    mmio.write(CSR_MSIX_AUTOMASK_ST_AD, 3);
}

fn mask(mmio: &mut impl IwlMmio) {
    mmio.write(CSR_MSIX_FH_INT_MASK_AD, u32::MAX);
    mmio.write(CSR_MSIX_HW_INT_MASK_AD, u32::MAX);
    let _ = mmio.read(CSR_MSIX_HW_INT_MASK_AD);
}

#[derive(Debug, Default, Copy, Clone)]
pub struct Causes {
    pub fh: u32,
    pub hw: u32,
}
impl Causes {
    pub fn fatal(self, bz: bool) -> bool {
        self.fh == u32::MAX
            || self.hw == u32::MAX
            || self.fh & (1 << 21) != 0
            || self.hw & ((1 << 3) | (1 << 6) | (1 << 29) | (1 << if bz { 5 } else { 25 })) != 0
    }
    /// Any RX-queue FH cause: a real RX interrupt. The MSI-X
    /// equivalent of Linux's `CSR_INT_BIT_FH_RX | CSR_INT_BIT_SW_RX`
    /// in the legacy ISR (`pcie/rx.c:2066-2074`).
    pub fn real_rx(self) -> bool {
        self.fh & MSIX_FH_INT_CAUSES_DATA_QUEUE != 0
    }
    /// The periodic one-shot fired (`pcie/rx.c:2077-2080`).
    pub fn periodic(self) -> bool {
        self.hw & MSIX_HW_INT_CAUSES_REG_PERIODIC != 0
    }
}

fn acknowledge(mmio: &mut impl IwlMmio) -> Causes {
    let causes = Causes {
        fh: mmio.read(CSR_MSIX_FH_INT_CAUSES_AD),
        hw: mmio.read(CSR_MSIX_HW_INT_CAUSES_AD),
    };
    if causes.fh != u32::MAX && causes.hw != u32::MAX {
        mmio.write(CSR_MSIX_FH_INT_CAUSES_AD, causes.fh);
        mmio.write(CSR_MSIX_HW_INT_CAUSES_AD, causes.hw);
        mmio.write(CSR_MSIX_AUTOMASK_ST_AD, 3);
    }
    causes
}

/// Hardware RX-queue ceiling: Linux `IWL_MAX_RX_HW_QUEUES`
/// (`iwl-trans.h:278`). The FH cause mask carries one bit per queue.
pub const MAX_RX_QUEUES: u8 = 16;

/// Queue-to-MSI-X-entry plan for the per-queue programme (#2998).
///
/// Two layouts exist. `single` is today's live routing: every RX queue
/// IVAR names entry 0, non-RX causes name entry 1, and both entries are
/// programmed to one host vector. `per_queue` is the Linux layout
/// (`pcie/trans.c` `iwl_pcie_set_interrupt_capa`): RX queue `q` names
/// entry `q`, non-RX causes name the last entry (`queues`, Linux's
/// `def_irq`), and every entry gets its own host vector, so
/// `entry_count == host_vector_count == queues + 1`.
///
/// Live code constructs only `single` plans until per-queue servicing
/// (per-queue pump tasks and a split state/dispatch path) exists:
/// selecting `per_queue` while one pump serialises every queue would
/// add IRQ surface for no parallelism. `per_queue`/`for_table` are the
/// allocation foundation the later phases select from, fixture-tested
/// here so the mapping is pinned before any handler depends on it.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct QueueVectorPlan {
    queues: u8,
    per_queue: bool,
}

impl QueueVectorPlan {
    /// Today's layout for `queues` RX queues sharing one host vector.
    pub const fn single(queues: u8) -> Option<Self> {
        if queues == 0 || queues > MAX_RX_QUEUES {
            None
        } else {
            Some(Self {
                queues,
                per_queue: false,
            })
        }
    }

    /// The Linux layout, only when the MSI-X table can hold one entry
    /// per RX queue plus the non-RX entry. A short table is refused
    /// here rather than silently sharing entries; whether a short
    /// table shrinks the queue count (Linux derives `num_rxqs` from
    /// the allocated vectors) or falls back to `single` is decided by
    /// the allocation phase, not hidden in this constructor.
    pub const fn per_queue(queues: u8, table_entries: u16) -> Option<Self> {
        match Self::single(queues) {
            Some(plan) if table_entries > queues as u16 => Some(Self {
                per_queue: true,
                ..plan
            }),
            _ => None,
        }
    }

    /// Per-queue when the table fits it, otherwise today's layout.
    /// `None` only for a queue count outside `1..=MAX_RX_QUEUES`.
    pub const fn for_table(queues: u8, table_entries: u16) -> Option<Self> {
        match Self::per_queue(queues, table_entries) {
            Some(plan) => Some(plan),
            None => Self::single(queues),
        }
    }

    pub const fn queues(self) -> u8 {
        self.queues
    }

    pub const fn is_per_queue(self) -> bool {
        self.per_queue
    }

    /// MSI-X table entries to reserve (`alloc_block` / KABI claims).
    pub const fn entry_count(self) -> u16 {
        if self.per_queue {
            self.queues as u16 + 1
        } else {
            2
        }
    }

    /// Distinct host vectors to allocate and install handlers on. The
    /// single layout's two entries share one; per-queue entries each
    /// need their own, or affinity retargeting one entry would move
    /// another queue's delivery with it.
    pub const fn host_vector_count(self) -> u16 {
        if self.per_queue {
            self.entry_count()
        } else {
            1
        }
    }

    /// Table entry queue `queue`'s RX IVAR must name.
    pub const fn rx_entry(self, queue: u8) -> Option<u8> {
        if queue >= self.queues {
            None
        } else if self.per_queue {
            Some(queue)
        } else {
            Some(0)
        }
    }

    /// Table entry every non-RX IVAR must name (Linux `def_irq`).
    pub const fn non_rx_entry(self) -> u8 {
        if self.per_queue {
            self.queues
        } else {
            1
        }
    }

    /// The CPU Linux `iwl_pcie_irq_set_affinity` hints queue `queue`'s
    /// vector to (`irq_set_affinity_hint`), `None` for a vector it leaves
    /// to the interrupt core. Only the RSS queues of the per-queue layout
    /// get one: not the default queue 0, not the non-RX `def_irq` entry,
    /// and nothing in the single layout (no RSS vector of its own, like
    /// Linux's MSI fallback). The per-queue layout shares no vector, so
    /// Linux's loop runs `i` = 1 .. `num_rxqs - 1` with `offset` = 2 and
    /// RSS queue `q` gets `cpumask_next(q - 2, cpu_online_mask)`: the first
    /// online CPU at or after `q - 1`.
    #[cfg(feature = "builtin")]
    pub fn affinity_hint_cpu(
        self,
        queue: u8,
        online: &narf_lib::cpumask::CpuMask,
    ) -> Option<usize> {
        if !self.per_queue || queue == 0 || queue >= self.queues {
            None
        } else {
            online.next_set(usize::from(queue) - 1)
        }
    }
}

/// Route the additional RX queues (`1..queues`; queue 0 is routed by
/// `configure`) per `plan`, unmask their FH causes, and rearm. Shared
/// by the built-in and module interrupt owners so both builds program
/// identical IVAR/mask state for a given plan.
pub fn program_additional_receive_queues(mmio: &mut impl IwlMmio, plan: QueueVectorPlan) {
    for queue in 1..plan.queues() {
        if let Some(entry) = plan.rx_entry(queue) {
            set_ivar(mmio, CSR_MSIX_RX_IVAR_AD_REG, queue, entry);
        }
    }
    let receive = (1u32 << plan.queues()) - 1;
    mmio.write(CSR_MSIX_FH_INT_MASK_AD, !(FH_ENABLED | receive));
    mmio.write(CSR_MSIX_AUTOMASK_ST_AD, 3);
}

#[cfg(feature = "builtin")]
struct Shared {
    mmio: super::IwlMmioImpl,
    pending: Causes,
}

/// Owns the handler cookie until device delivery is disabled and handlers
/// are synchronized. The hard IRQ only acknowledges/latches causes; all
/// DMA processing stays in the driver task.
#[cfg(feature = "builtin")]
pub struct Interrupts {
    cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    table: narf_bus::MsixTable,
    vector: u8,
    shared: Box<IrqSafeSpinLock<Shared>>,
}
#[cfg(feature = "builtin")]
impl core::fmt::Debug for Interrupts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlInterrupts")
            .field("vector", &self.vector)
            .finish_non_exhaustive()
    }
}
#[cfg(feature = "builtin")]
fn handler(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    // SAFETY: Interrupts owns this stable Box until disable + synchronize.
    let shared = unsafe { &*(cookie as *const IrqSafeSpinLock<Shared>) };
    let mut state = shared.lock();
    let causes = acknowledge(&mut state.mmio);
    state.pending.fh |= causes.fh;
    state.pending.hw |= causes.hw;
    if causes.fh | causes.hw != 0 {
        narf_interrupts::dispatch::IrqStatus::Handled
    } else {
        narf_interrupts::dispatch::IrqStatus::None
    }
}
#[cfg(feature = "builtin")]
impl Interrupts {
    pub fn new(
        cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
        device: &narf_bus::BusDevice,
        region: narf_bus::MmioRegion,
    ) -> Result<Self, &'static str> {
        if region.len < 0x28c0 {
            return Err("Wi-Fi BAR is too short for MSI-X");
        }
        let mut table = super::mmio::invoke(cap, || narf_bus::enable_msix(cap, device))
            .map_err(|_| "Wi-Fi authority revoked")?
            .map_err(|_| "Wi-Fi has no MSI-X table")?;
        table
            .alloc_block(2)
            .map_err(|_| "Wi-Fi MSI-X table too small")?;
        super::mmio::invoke(cap, || {
            // SAFETY: owned config/table, in the live invocation; no handler yet.
            unsafe {
                table.disable();
            }
        })
        .map_err(|_| "Wi-Fi authority revoked")?;
        let vector = narf_interrupts::vector::alloc().map_err(|_| "no Wi-Fi IRQ vector")?;
        narf_interrupts::dispatch::enable_irq(vector);
        let shared = Box::new(IrqSafeSpinLock::new(Shared {
            mmio: super::IwlMmioImpl::new(region, *cap),
            pending: Causes::default(),
        }));
        mask(&mut shared.lock().mmio);
        let cookie = (&*shared as *const IrqSafeSpinLock<Shared>) as u64;
        narf_interrupts::dispatch::install_handler_named_domain(
            vector, "iwlwifi", cookie, handler, 9,
        );
        let mut this = Self {
            cap: *cap,
            table,
            vector,
            shared,
        };
        // `pci_enable_msix_range` + `request_threaded_irq` with no affinity
        // request: the interrupt core places the vector. The single layout
        // has no RSS vector, so no `iwl_pcie_irq_set_affinity` hint applies
        // ([`QueueVectorPlan::affinity_hint_cpu`]). Both entries carry the
        // one host vector, and its chip hook is the last entry activated:
        // the RX entry goes last so that it follows a later move.
        super::mmio::invoke(cap, || {
            for slot in [1, 0] {
                // SAFETY: reserved entries and exclusive config/BAR ownership
                // remain within the current capability invocation.
                unsafe { this.table.activate_vector(slot, vector, None) }
                    .map_err(|_| "cannot route Wi-Fi MSI-X")?;
            }
            Ok(())
        })
        .map_err(|_| "Wi-Fi authority revoked")??;
        Ok(this)
    }

    pub fn enable(&mut self, bz: bool) -> Result<(), &'static str> {
        {
            let mut state = self.shared.lock();
            state.pending = Causes::default();
            configure(&mut state.mmio, bz);
        }
        super::mmio::invoke(&self.cap, || {
            // SAFETY: retained entries/handler, exclusive device, live invocation.
            unsafe { self.table.enable().map_err(|_| "cannot enable Wi-Fi MSI-X") }
        })
        .map_err(|_| "Wi-Fi authority revoked")?
    }
    /// Additional RFH rings share the already retained RX MSI-X slot and
    /// host vector. This changes neither handler lifetime nor table ownership.
    pub(super) fn receive_queues(&mut self, count: u8) -> Result<(), &'static str> {
        let Some(plan) = QueueVectorPlan::single(count) else {
            return Err("RFH interrupt queue count outside native mask");
        };
        super::mmio::invoke(&self.cap, || {
            let mut state = self.shared.lock();
            program_additional_receive_queues(&mut state.mmio, plan);
        })
        .map_err(|_| "Wi-Fi authority revoked")
    }
    pub fn mask(&mut self) -> bool {
        mask(&mut self.shared.lock().mmio);
        super::mmio::invoke(&self.cap, || {
            // SAFETY: owned table/config, live invocation and retained cookie.
            unsafe {
                self.table.disable();
            }
        })
        .is_ok()
    }
    pub fn take_causes(&self) -> Causes {
        let mut state = self.shared.lock();
        let fresh = acknowledge(&mut state.mmio);
        let pending = core::mem::take(&mut state.pending);
        Causes {
            fh: fresh.fh | pending.fh,
            hw: fresh.hw | pending.hw,
        }
    }
    pub fn vector(&self) -> u8 {
        self.vector
    }
}
#[cfg(feature = "builtin")]
impl Drop for Interrupts {
    fn drop(&mut self) {
        let masked = self.mask();
        narf_interrupts::dispatch::disable_irq(self.vector);
        let cookie = (&*self.shared as *const IrqSafeSpinLock<Shared>) as u64;
        narf_interrupts::dispatch::remove_handler(self.vector, "iwlwifi", cookie);
        narf_interrupts::dispatch::synchronize_irq(self.vector);
        // Revocation prevents proving device delivery disabled. Keep this
        // vector reserved rather than routing stale device IRQs to a new owner.
        if masked {
            let _ = narf_interrupts::vector::free(self.vector);
        }
    }
}

/// Construct BEFORE inspecting rings, so completion between drain and await
/// cannot be lost. The timer also bounds waits for lost interrupts/recovery.
#[cfg(feature = "builtin")]
#[derive(Debug)]
pub struct Activity {
    irq: Option<narf_interrupts::wait::WaitForIrq>,
    timer: narf_time::SleepUntil,
    yielded: bool,
}
#[cfg(feature = "builtin")]
impl Activity {
    pub fn new(vector: Option<u8>, max_ms: u64) -> Self {
        Self {
            yielded: false,
            irq: vector.map(narf_interrupts::wait::wait_for_irq),
            timer: narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(
                if vector.is_some() { max_ms } else { 1 } * 1_000_000,
            )),
        }
    }
}
#[cfg(feature = "builtin")]
impl Future for Activity {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // A retained firmware future may be driven by a synchronous drain.
        // Always yield once per wait, even if an IRQ stream is already ready,
        // so one poll cannot spin through an unbounded sequence of completions.
        if !self.yielded {
            self.yielded = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if let Some(irq) = self.irq.as_mut() {
            if Pin::new(irq).poll(cx).is_ready() {
                return Poll::Ready(());
            }
        }
        Pin::new(&mut self.timer).poll(cx)
    }
}

/// The module build's interrupt owner and wait: the same names over the
/// KABI's MSI-X vectors and task-context callbacks.
#[cfg(feature = "module")]
#[path = "module/msix.rs"]
mod kabi;
#[cfg(feature = "module")]
pub use kabi::{Activity, Interrupts};

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn smoke_iwl_activity_yields_before_an_already_ready_timer() -> TestResult {
        let mut activity = Activity {
            irq: None,
            timer: narf_time::sleep_cycles(0),
            yielded: false,
        };
        let mut cx = Context::from_waker(core::task::Waker::noop());
        if Pin::new(&mut activity).poll(&mut cx).is_ready()
            || Pin::new(&mut activity).poll(&mut cx).is_pending()
        {
            return TestResult::Fail(
                "firmware wait skipped bounded yield or lost ready completion",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/progress",
        smoke_iwl_activity_yields_before_an_already_ready_timer
    );

    #[derive(Default)]
    struct Mmio(alloc::collections::BTreeMap<u32, u32>);
    impl IwlMmio for Mmio {
        fn read(&mut self, off: u32) -> u32 {
            *self.0.get(&off).unwrap_or(&0)
        }
        fn write(&mut self, off: u32, value: u32) {
            self.0.insert(off, value);
        }
    }
    fn smoke_msix_real_offsets_and_bz_causes() -> TestResult {
        let mut m = Mmio::default();
        configure(&mut m, true);
        if m.read(0x2880) & 0xff != 0x80
            || m.read(0x2890) & 0xffff != 0x8181
            || m.read(0x28a4) & 0xff00 != 0x8100
            || m.read(0x2804) != !0x002b0001
            || m.read(0x280c) & (1 << 5) != 0
            || m.read(0x280c) & (1 << 25) == 0
        {
            return TestResult::Fail("MSI-X routing differs from AX210/Bz register map");
        }
        if !(Causes { fh: 0, hw: 1 << 5 }).fatal(true)
            || (Causes { fh: 0, hw: 1 << 5 }).fatal(false)
        {
            return TestResult::Fail("firmware error cause generation mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/msix",
        smoke_msix_real_offsets_and_bz_causes
    );
    fn smoke_msix_completion_before_wait_poll() -> TestResult {
        struct Wakes(core::sync::atomic::AtomicUsize);
        impl alloc::task::Wake for Wakes {
            fn wake(self: alloc::sync::Arc<Self>) {
                self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
        }
        let vector = narf_interrupts::vector::alloc().expect("test IRQ vector");
        narf_interrupts::dispatch::enable_irq(vector);
        let mut activity = Activity::new(Some(vector), 10_000);
        // Device completion arrives after the ring was inspected, before
        // the driver first polls its wait. The mandatory bounded yield must
        // self-wake, then deliver that captured completion without a timeout.
        narf_interrupts::dispatch::on_irq(vector);
        let wakes = alloc::sync::Arc::new(Wakes(core::sync::atomic::AtomicUsize::new(0)));
        let waker = core::task::Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let yielded = Pin::new(&mut activity).poll(&mut cx).is_pending();
        let self_woken = wakes.0.load(core::sync::atomic::Ordering::Relaxed) != 0;
        let ready = Pin::new(&mut activity).poll(&mut cx).is_ready();
        drop(activity);
        narf_interrupts::dispatch::disable_irq(vector);
        let _ = narf_interrupts::vector::free(vector);
        if !yielded || !self_woken || !ready {
            return TestResult::Fail("captured IRQ lost after bounded self-waking yield");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/msix",
        smoke_msix_completion_before_wait_poll
    );

    fn smoke_msix_w1c_and_rearm() -> TestResult {
        struct W1c {
            fh: u32,
            hw: u32,
            rearmed: u32,
        }
        impl IwlMmio for W1c {
            fn read(&mut self, off: u32) -> u32 {
                match off {
                    0x2800 => self.fh,
                    0x2808 => self.hw,
                    _ => 0,
                }
            }
            fn write(&mut self, off: u32, value: u32) {
                match off {
                    0x2800 => self.fh &= !value,
                    0x2808 => self.hw &= !value,
                    0x2810 => self.rearmed |= value,
                    _ => {}
                }
            }
        }
        let mut m = W1c {
            fh: 1,
            hw: 1 << 5,
            rearmed: 0,
        };
        let causes = acknowledge(&mut m);
        if causes.fh != 1 || !causes.fatal(true) || m.fh != 0 || m.hw != 0 || m.rearmed != 3 {
            return TestResult::Fail("RX/error acknowledgement failed to rearm both entries");
        }
        let empty = acknowledge(&mut m);
        if empty.fh != 0 || empty.hw != 0 {
            return TestResult::Fail("stale cause replayed");
        }
        m.fh = u32::MAX;
        m.rearmed = 0;
        if !acknowledge(&mut m).fatal(true) || m.rearmed != 0 {
            return TestResult::Fail("disappeared device rearmed");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/wireless/iwlwifi/msix", smoke_msix_w1c_and_rearm);

    fn smoke_msix_queue_vector_plan_mapping() -> TestResult {
        // Out-of-range queue counts have no plan in either layout.
        if QueueVectorPlan::single(0).is_some()
            || QueueVectorPlan::single(MAX_RX_QUEUES + 1).is_some()
            || QueueVectorPlan::for_table(0, 32).is_some()
        {
            return TestResult::Fail("queue-vector plan accepted an out-of-range queue count");
        }
        // Today's layout: 2 entries, 1 host vector, every queue on
        // entry 0, non-RX on entry 1.
        let Some(single) = QueueVectorPlan::single(4) else {
            return TestResult::Fail("single plan refused 4 queues");
        };
        if single.is_per_queue()
            || single.entry_count() != 2
            || single.host_vector_count() != 1
            || single.non_rx_entry() != 1
            || (0..4).any(|queue| single.rx_entry(queue) != Some(0))
            || single.rx_entry(4).is_some()
        {
            return TestResult::Fail("single queue-vector plan mapping differs from live routing");
        }
        // Linux layout needs queues + 1 entries; a table one short is
        // refused, and for_table falls back to the single layout.
        if QueueVectorPlan::per_queue(4, 4).is_some()
            || QueueVectorPlan::for_table(4, 4) != Some(single)
        {
            return TestResult::Fail("short MSI-X table did not refuse/fall back");
        }
        let Some(per_queue) = QueueVectorPlan::per_queue(4, 5) else {
            return TestResult::Fail("per-queue plan refused a fitting table");
        };
        if !per_queue.is_per_queue()
            || per_queue.entry_count() != 5
            || per_queue.host_vector_count() != 5
            || per_queue.non_rx_entry() != 4
            || (0..4).any(|queue| per_queue.rx_entry(queue) != Some(queue))
            || per_queue.rx_entry(4).is_some()
            || QueueVectorPlan::for_table(4, 5) != Some(per_queue)
        {
            return TestResult::Fail("per-queue plan mapping differs from the Linux layout");
        }
        // `iwl_pcie_irq_set_affinity`: no hint for the default queue, RSS
        // queue q on `cpumask_next(q - 2, online)`; none in the single
        // layout, past the queues, or without an online CPU there.
        use narf_lib::cpumask::CpuMask;
        let online = CpuMask::first_n(4);
        let spread = [None, Some(0), Some(1), Some(2)];
        let sparse = CpuMask::EMPTY.with(0).with(2).with(3);
        let sparse_spread = [None, Some(0), Some(2), Some(2)];
        if (0..4).any(|queue| {
            per_queue.affinity_hint_cpu(queue, &online) != spread[usize::from(queue)]
                || per_queue.affinity_hint_cpu(queue, &sparse) != sparse_spread[usize::from(queue)]
                || single.affinity_hint_cpu(queue, &online).is_some()
        }) || per_queue.affinity_hint_cpu(4, &online).is_some()
            || per_queue.affinity_hint_cpu(1, &CpuMask::EMPTY).is_some()
        {
            return TestResult::Fail("queue affinity hint differs from iwl_pcie_irq_set_affinity");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/msix",
        smoke_msix_queue_vector_plan_mapping
    );

    fn smoke_msix_queue_vector_plan_ivar_fixture() -> TestResult {
        // Per-queue plan over the register fixture: queue q's IVAR
        // byte is entry q with NON_AUTO_CLEAR, FH mask unmasks the
        // four queue causes, automask rearms as today.
        let Some(plan) = QueueVectorPlan::per_queue(4, 5) else {
            return TestResult::Fail("per-queue plan refused a fitting table");
        };
        let mut m = Mmio::default();
        configure(&mut m, false);
        program_additional_receive_queues(&mut m, plan);
        if m.read(CSR_MSIX_RX_IVAR_AD_REG) != 0x8382_8180
            || m.read(CSR_MSIX_FH_INT_MASK_AD) != !(FH_ENABLED | 0xf)
            || m.read(CSR_MSIX_AUTOMASK_ST_AD) != 3
        {
            return TestResult::Fail("per-queue IVAR programming differs from the plan");
        }
        // The live single plan programs exactly today's bytes: every
        // queue IVAR names entry 0.
        let Some(single) = QueueVectorPlan::single(4) else {
            return TestResult::Fail("single plan refused 4 queues");
        };
        let mut m = Mmio::default();
        configure(&mut m, false);
        program_additional_receive_queues(&mut m, single);
        if m.read(CSR_MSIX_RX_IVAR_AD_REG) != 0x8080_8080
            || m.read(CSR_MSIX_FH_INT_MASK_AD) != !(FH_ENABLED | 0xf)
            || m.read(CSR_MSIX_AUTOMASK_ST_AD) != 3
        {
            return TestResult::Fail("single-plan IVAR programming changed live routing");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/msix",
        smoke_msix_queue_vector_plan_ivar_fixture
    );
}

/// Per-queue servicing readiness (issue #2998): the
/// per-queue MSI-X layout may be selected only together
/// with per-queue servicing — one pump task and one
/// installed handler per RX queue. Selecting it under the
/// single serial pump would add IRQ surface for no
/// parallelism, so readiness requires all three.
pub fn per_queue_servicing_ready(
    plan: QueueVectorPlan,
    pump_tasks: u8,
    handlers_installed: u8,
) -> bool {
    plan.is_per_queue() && pump_tasks >= plan.queues() && handlers_installed >= plan.queues()
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2998_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iwlwifi_per_queue_servicing_ready() -> TestResult {
        let per_queue = match QueueVectorPlan::per_queue(4, 8) {
            Some(plan) => plan,
            None => return TestResult::Fail("per-queue plan must construct"),
        };
        let single = match QueueVectorPlan::single(4) {
            Some(plan) => plan,
            None => return TestResult::Fail("single plan must construct"),
        };
        if !per_queue_servicing_ready(per_queue, 4, 4)
            || per_queue_servicing_ready(per_queue, 1, 4)
            || per_queue_servicing_ready(per_queue, 4, 1)
            || per_queue_servicing_ready(single, 4, 4)
        {
            return TestResult::Fail("per-queue layout needs per-queue pumps+handlers");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi",
        smoke_iwlwifi_per_queue_servicing_ready
    );
}
