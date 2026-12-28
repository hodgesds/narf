// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/i40e/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Stable interface ownership and replaceable, exclusively rebuilt hardware.
//! Workers lease an Arc for a bounded operation; recovery withdraws publication
//! and waits for every lease before touching DMA or queue configuration.

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryStatus {
    pub recovering: bool,
    /// Successful rebuilds, also the current hardware generation.
    pub generation: u64,
    pub failed_attempts: u64,
    pub last_error: Option<I40eError>,
}

struct Runtime {
    hardware: Option<Arc<Hardware>>,
    status: RecoveryStatus,
}

/// i40e PTP clock state (Linux `i40e_ptp.c`): the PRTTSYN
/// counter registered as a PHC at probe, one outstanding TX
/// timestamp request, completed events for `take_timestamp`.
#[derive(Debug)]
struct PtpState {
    config: narf_net::nic::TimestampConfig,
    ppb: i32,
    pending_tx: Option<(u64, u64)>,
    events: alloc::collections::VecDeque<narf_net::nic::Timestamp>,
    skipped: u64,
    timeouts: u64,
}
impl PtpState {
    const fn new() -> Self {
        Self {
            config: narf_net::nic::TimestampConfig {
                tx: false,
                rx: false,
            },
            ppb: 0,
            pending_tx: None,
            events: alloc::collections::VecDeque::new(),
            skipped: 0,
            timeouts: 0,
        }
    }
    fn cancel_pending(&mut self, error: i32) {
        if let Some((cookie, _)) = self.pending_tx.take() {
            self.events.push_back(narf_net::nic::Timestamp {
                cookie,
                nanoseconds: 0,
                transmit: true,
                error: Some(error),
            });
        }
    }
}

/// A stable registered interface. MAC, frame-ring endpoints and queue count
/// survive every reset; runtime hardware is never exposed as a borrowed field.
pub struct I40eNic {
    pub device_id: u16,
    pub port_num: u8,
    pub mac: [u8; 6],
    queues: usize,
    rss: rss::RssConfig,
    runtime: IrqSafeSpinLock<Runtime>,
    tx_rejected: AtomicU64,
    rx_dropped: AtomicU64,
    /// What the stack wants to receive, across hardware rebuilds.
    rx_mode: IrqSafeSpinLock<RxMode>,
    /// `__I40E_MACVLAN_SYNC_PENDING`: the firmware does not know it yet.
    rx_mode_changed: AtomicBool,
    /// `__I40E_VSI_SYNCING_FILTERS`: somebody is telling it.
    rx_mode_syncing: AtomicBool,
    /// WoL state (issue #792): the stored enable plus the
    /// platform-supplied board record.
    wol: IrqSafeSpinLock<wol::WolState>,
    /// PTP clock state (#4076), stable across hardware rebuilds.
    ptp: IrqSafeSpinLock<PtpState>,
    /// Registered PHC index (`/dev/ptpN`), -1 before probe.
    phc_index: core::sync::atomic::AtomicI32,
    /// True while the PF is suspended (datapath gate).
    suspended: AtomicBool,
    pub(super) rx_ipc_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    pub(super) tx_ipc_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// The `eth%d` name `iface::register` assigned at probe (issue
    /// #784). Publication survives hardware rebuilds like the MAC and
    /// the ring endpoints do — it names this stable interface, not a
    /// hardware generation.
    ifname: crate::publish::IfName,
}
impl core::fmt::Debug for I40eNic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("I40eNic")
            .field("device_id", &self.device_id)
            .field("mac", &self.mac)
            .field("queues", &self.queues)
            .field("recovery", &self.recovery_status())
            .finish_non_exhaustive()
    }
}
impl I40eNic {
    pub(super) fn new(
        hardware: Hardware,
        rx: Consumer<Frame, RX_RING_N>,
        tx: Producer<Frame, TX_RING_N>,
    ) -> Self {
        Self {
            device_id: hardware.device_id,
            port_num: hardware.port_num,
            mac: hardware.mac,
            queues: hardware.queues.len(),
            rss: hardware.rss.clone(),
            runtime: IrqSafeSpinLock::new(Runtime {
                hardware: Some(Arc::new(hardware)),
                status: RecoveryStatus::default(),
            }),
            tx_rejected: AtomicU64::new(0),
            rx_dropped: AtomicU64::new(0),
            rx_mode: IrqSafeSpinLock::new(RxMode {
                all_multicast: ALWAYS_ALL_MULTICAST,
                ..RxMode::default()
            }),
            rx_mode_changed: AtomicBool::new(true),
            rx_mode_syncing: AtomicBool::new(false),
            wol: IrqSafeSpinLock::new(wol::WolState::default()),
            ptp: IrqSafeSpinLock::new(PtpState::new()),
            phc_index: core::sync::atomic::AtomicI32::new(-1),
            suspended: AtomicBool::new(false),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx)),
            ifname: crate::publish::IfName::new(),
        }
    }
    fn lease(&self) -> Option<(Arc<Hardware>, u64)> {
        let runtime = self.runtime.lock();
        runtime
            .hardware
            .as_ref()
            .map(|hw| (hw.clone(), runtime.status.generation))
    }
    pub fn queue_count(&self) -> usize {
        self.queues
    }
    pub fn recovery_status(&self) -> RecoveryStatus {
        self.runtime.lock().status
    }
    pub fn dropped_frames(&self) -> (u64, u64) {
        (
            self.tx_rejected.load(Ordering::Relaxed),
            self.rx_dropped.load(Ordering::Relaxed),
        )
    }
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
    /// The interface name `iface::register` gave this PF (`eth%d`);
    /// empty until probe publishes it.
    pub fn ifname(&self) -> &'static str {
        self.ifname.get()
    }
    pub(super) fn set_ifname(&self, name: alloc::string::String) {
        self.ifname.set(name);
    }
    pub fn link_status(&self) -> LinkStatus {
        self.lease()
            .filter(|(hw, _)| !hw.irq().failed())
            .map(|(hw, _)| hw.link_status())
            .unwrap_or_default()
    }
    pub fn link_up(&self) -> bool {
        self.link_status().link_up
    }
    /// Programmed MTU (issue #802): the hardware's, when leased,
    /// else the 1500 default (no hardware generation is published
    /// yet, or recovery is mid-rebuild).
    pub fn mtu(&self) -> u32 {
        self.lease()
            .map(|(hw, _)| *hw.mtu.lock())
            .unwrap_or(super::mtu::STD_MTU)
    }
    /// Change the MTU (issue #802). Fails while no hardware
    /// generation is leased (recovery mid-rebuild); the caller
    /// retries once the PF is back.
    pub fn set_mtu(&self, mtu: u32) -> Result<(), i32> {
        let (hw, _) = self.lease().ok_or(5i32)?; // EIO
        hw.set_mtu(mtu)
    }
    /// `i40e_set_rx_mode`: receive what `mode` says. This cannot fail; what the
    /// firmware does not take now, it is told later.
    pub fn set_rx_mode(&self, mode: RxMode) {
        *self.rx_mode.lock() = mode;
        self.rx_mode_changed.store(true, Ordering::Release);
        self.sync_rx_mode();
    }
    /// `i40e_sync_filters_subtask`: tell the firmware what changed. Whoever is
    /// at it already looks again when it is done.
    fn sync_rx_mode(&self) {
        while self.rx_mode_changed.load(Ordering::Acquire) {
            if self.rx_mode_syncing.swap(true, Ordering::AcqRel) {
                return;
            }
            let synced = self.lease().is_some_and(|(hw, _)| {
                self.rx_mode_changed.store(false, Ordering::Release);
                let mode = self.rx_mode.lock().clone();
                hw.sync_filters(&mode).is_ok()
            });
            if !synced {
                // "come back and try again later": the admin pump does.
                self.rx_mode_changed.store(true, Ordering::Release);
            }
            self.rx_mode_syncing.store(false, Ordering::Release);
            if !synced {
                return;
            }
        }
    }
    /// Firmware PHY abilities via the leased hardware generation.
    pub fn aq_get_phy_abilities(
        &self,
        report_qualified_modules: bool,
    ) -> Result<PhyAbilities, I40eError> {
        let (hw, _) = self.lease().ok_or(I40eError::DeviceFailed)?;
        hw.aq_get_phy_abilities(report_qualified_modules)
    }
    /// Program PHY config via the leased hardware generation.
    pub fn aq_set_phy_config(&self, config: &PhyConfig) -> Result<(), I40eError> {
        let (hw, _) = self.lease().ok_or(I40eError::DeviceFailed)?;
        hw.aq_set_phy_config(config)
    }
    /// Submit using a stable Toeplitz flow hash. Recovery returns DeviceFailed
    /// until every queue and interrupt route has been restored.
    pub fn transmit_with_meta(
        &self,
        frame: &[u8],
        meta: narf_net::TxMeta,
    ) -> Result<(), I40eError> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(I40eError::Suspended);
        }
        let (hw, _) = self.lease().ok_or(I40eError::DeviceFailed)?;
        hw.transmit_with_meta(frame, meta, self.rss.tx_queue(frame, self.queues))
    }
    pub fn transmit(&self, frame: &[u8]) -> Result<(), I40eError> {
        self.transmit_with_meta(frame, narf_net::TxMeta::plain())
    }

    // ── PTP hardware clock (#4076) ──────────────────────────────

    pub fn phc_index(&self) -> i32 {
        self.phc_index.load(Ordering::Acquire)
    }
    pub(super) fn set_phc_index(&self, index: i32) {
        self.phc_index.store(index, Ordering::Release);
    }
    pub fn ptp_ppb(&self) -> i32 {
        self.ptp.lock().ppb
    }
    pub fn ptp_config(&self) -> narf_net::nic::TimestampConfig {
        self.ptp.lock().config
    }

    /// Start the PRTTSYN counter at the link-speed increment
    /// (Linux `i40e_ptp_init`): TSYNENA on, INCVAL programmed.
    pub fn ptp_init(&self) {
        let Some((hw, _)) = self.lease() else { return };
        let inc = ptp::incval(self.link_status().speed());
        // SAFETY: leased hardware; CSR window owned by this PF.
        unsafe {
            hw.csr.write32(ptp::REG_INC_L, inc as u32);
            hw.csr.write32(ptp::REG_INC_H, (inc >> 32) as u32);
            hw.csr.write32(ptp::REG_CTL1, ptp::ctl1_word(false));
        }
    }

    pub fn clock_read_ns(&self) -> Result<u64, i32> {
        let (hw, _) = self.lease().ok_or(19)?;
        let _ptp = self.ptp.lock();
        // SAFETY: leased hardware; low read latches high.
        let lo = unsafe { hw.csr.read32(ptp::REG_TIME_L) };
        // SAFETY: leased hardware; high half latched by the low
        // read, ptp lock held across the pair.
        let hi = unsafe { hw.csr.read32(ptp::REG_TIME_H) };
        Ok((u64::from(hi) << 32) | u64::from(lo))
    }

    pub fn clock_set_ns(&self, ns: u64) -> Result<(), i32> {
        let (hw, _) = self.lease().ok_or(19)?;
        let _ptp = self.ptp.lock();
        // SAFETY: leased hardware; high write commits.
        unsafe {
            hw.csr.write32(ptp::REG_TIME_L, ns as u32);
            hw.csr.write32(ptp::REG_TIME_H, (ns >> 32) as u32);
        }
        Ok(())
    }

    /// Step + frequency adjust (Linux `i40e_ptp_adjtime` /
    /// `adjfine`): delta steps the counter, ppb reprograms
    /// INCVAL from the link-speed base.
    pub fn clock_adjust(&self, delta_ns: i64, ppb: i32) -> Result<(), i32> {
        let inc = ptp::adjfine_incval(self.link_status().speed(), ppb).ok_or(34)?;
        if delta_ns != 0 {
            let now = self.clock_read_ns()?;
            let next = u64::try_from(i128::from(now) + i128::from(delta_ns)).map_err(|_| 22)?;
            self.clock_set_ns(next)?;
        }
        let (hw, _) = self.lease().ok_or(19)?;
        let mut state = self.ptp.lock();
        // SAFETY: leased hardware.
        unsafe {
            hw.csr.write32(ptp::REG_INC_L, inc as u32);
            hw.csr.write32(ptp::REG_INC_H, (inc >> 32) as u32);
        }
        state.ppb = ppb;
        Ok(())
    }

    /// Apply an hwtstamp config (Linux
    /// `i40e_ptp_set_timestamp_mode`): RX capture programs
    /// CTL1 V2+UDP; TX is gated by the reservation path.
    /// Disabling TX cancels an outstanding request.
    pub fn set_ptp_config(&self, config: narf_net::nic::TimestampConfig) -> Result<(), i32> {
        let (hw, _) = self.lease().ok_or(19)?;
        let mut state = self.ptp.lock();
        if !config.tx && state.config.tx {
            state.cancel_pending(125);
        }
        // SAFETY: leased hardware.
        unsafe { hw.csr.write32(ptp::REG_CTL1, ptp::ctl1_word(config.rx)) };
        state.config = config;
        Ok(())
    }

    pub fn ptp_reserve_tx(&self, cookie: u64) -> bool {
        let mut state = self.ptp.lock();
        if !state.config.tx {
            return false;
        }
        if state.pending_tx.is_some() || state.events.len() >= 252 {
            state.skipped += 1;
            return false;
        }
        state.pending_tx = Some((cookie, narf_time::monotonic_ns()));
        true
    }

    pub fn ptp_unreserve_tx(&self, cookie: u64) {
        let mut state = self.ptp.lock();
        if state.pending_tx.is_some_and(|(c, _)| c == cookie) {
            state.pending_tx = None;
        }
    }

    /// Collect a completed TX stamp and pop the oldest event;
    /// a request older than a second completes ETIMEDOUT.
    pub fn ptp_take_timestamp(&self) -> Option<narf_net::nic::Timestamp> {
        let mut state = self.ptp.lock();
        if let Some((cookie, start)) = state.pending_tx {
            if let Some((hw, _)) = self.lease() {
                // SAFETY: leased hardware.
                let stat = unsafe { hw.csr.read32(ptp::REG_STAT0) };
                if stat & ptp::STAT0_TXTIME_VALID != 0 {
                    // SAFETY: leased hardware; high read clears.
                    let lo = unsafe { hw.csr.read32(ptp::REG_TXTIME_L) };
                    // SAFETY: leased hardware; high read clears the
                    // TXTIME slot, state lock held across the pair.
                    let hi = unsafe { hw.csr.read32(ptp::REG_TXTIME_H) };
                    state.pending_tx = None;
                    state.events.push_back(narf_net::nic::Timestamp {
                        cookie,
                        nanoseconds: (u64::from(hi) << 32) | u64::from(lo),
                        transmit: true,
                        error: None,
                    });
                } else if narf_time::monotonic_ns().saturating_sub(start) > 1_000_000_000 {
                    state.timeouts += 1;
                    state.cancel_pending(110);
                }
            }
        }
        state.events.pop_front()
    }

    /// Captured RX stamp from the first valid RXTIME slot, when
    /// RX capture is on (reading high clears the slot).
    pub fn ptp_rx_timestamp_ns(&self) -> Option<u64> {
        let state = self.ptp.lock();
        if !state.config.rx {
            return None;
        }
        let (hw, _) = self.lease()?;
        // SAFETY: leased hardware.
        let stat = unsafe { hw.csr.read32(ptp::REG_STAT1) } & ptp::STAT1_RXTIME_VALID;
        let slot = (0..4).find(|i| stat & (1 << i) != 0)?;
        // SAFETY: leased hardware; high read clears the slot.
        let lo = unsafe { hw.csr.read32(ptp::reg_rxtime_l(slot)) };
        // SAFETY: leased hardware; high read clears the RXTIME
        // slot, state lock held across the pair.
        let hi = unsafe { hw.csr.read32(ptp::reg_rxtime_h(slot)) };
        Some((u64::from(hi) << 32) | u64::from(lo))
    }
    /// Compatibility polling across all hardware queues. Returns
    /// `None` while the PF is suspended.
    pub fn receive(&self) -> Option<alloc::vec::Vec<u8>> {
        if self.suspended.load(Ordering::Acquire) {
            return None;
        }
        let (hw, _) = self.lease()?;
        if hw.irq().failed() || hw.suspended() {
            return None;
        }
        for queue in hw.queues.iter() {
            // SAFETY: lease prevents reset; queue lock serializes its consumers.
            if let Some(bytes) = unsafe { queue.lock().receive(&hw.csr) } {
                return Some(bytes);
            }
        }
        None
    }

    // ── Wake-on-LAN (issue #792) ────────────────────────────────────

    /// Install the platform-supplied WoL board record (Linux's NVM
    /// word + partition + capability discovery, once that lane
    /// lands). Until then the default record reports WoL
    /// unsupported.
    pub fn set_wol_board(&self, board: wol::WolBoard) {
        self.wol.lock().board = board;
    }

    /// Read the WoL surface (Linux `i40e_get_wol`):
    /// `(supported, wolopts)`.
    pub fn get_wol(&self) -> (u32, u32) {
        let state = self.wol.lock();
        (
            wol::wol_supported_opts(&state.board, self.port_num),
            wol::wol_opts(&state.board, self.port_num, state.enabled),
        )
    }

    /// Set the WoL enable (Linux `i40e_set_wol` semantics):
    /// `Err(I40eError::WolUnsupported)` when the board record does
    /// not permit WoL on this PF or the word carries anything but
    /// `WAKE_MAGIC`.
    pub fn set_wol(&self, wolopts: u32) -> Result<(), I40eError> {
        let mut state = self.wol.lock();
        let enabled = wol::set_wol(&state.board, self.port_num, wolopts)
            .map_err(|_| I40eError::WolUnsupported)?;
        state.enabled = enabled;
        Ok(())
    }

    /// Suspend this PF for system suspend (issues #792, #793):
    /// quiesce the hardware via [`super::Hardware::suspend`]
    /// (mask interrupts, disable every LAN queue via the `pm`
    /// plan, gate the hardware datapath), then program the
    /// firmware magic-wake filters when WoL is enabled and the
    /// board record reports the `WOL_MC_MAGIC_PKT_WAKE`
    /// capability, and write the PFPM arming words — which happen
    /// regardless of the AQ outcome, as in Linux — and publish
    /// link down. The queue/TX pumps idle on the `suspended`
    /// gate until resume. Idempotent: a second suspend is a
    /// no-op. The PCI PME enable is the platform power layer's
    /// job (`narf_bus::pci_pme`); this programs only the
    /// device-side wake filtering. A failed magic-wake AQ command
    /// is logged and does not stop the PFPM arming or fail the
    /// suspend: Linux `i40e_suspend` -> `i40e_io_suspend` returns 0
    /// and `i40e_enable_mc_magic_wake` is `void`. The PM core does
    /// not resume a device whose suspend failed (`device_resume`
    /// checks `power.is_suspended`), so a suspend that quiesced the
    /// PF must not report a failure.
    ///
    /// Deviation from Linux, documented: Linux's suspend also
    /// tears the queues down (`i40e_prep_for_reset`) and its
    /// resume rebuilds the PF (`i40e_reset_and_rebuild`). NARF
    /// suspend quiesces the queues via the `pm` plan instead of
    /// a reset. Resume re-enables them through the same plan when
    /// the PF kept its registers in D3, and has the recovery pump
    /// rebuild it when it did not.
    pub fn suspend(&self) -> Result<(), I40eError> {
        let (hw, _) = self.lease().ok_or(I40eError::DeviceFailed)?;
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        // Issue #793: quiesce the hardware first — mask interrupts
        // and disable every LAN queue via the `pm` plan, and gate
        // the hardware datapath.
        hw.suspend()?;
        let (enabled, mc_magic) = {
            let state = self.wol.lock();
            (state.enabled, state.board.mc_magic_wake)
        };
        if enabled && mc_magic {
            hw.enable_mc_magic_wake();
        }
        hw.set_wol_pfpm(enabled);
        crate::publish::publish_link(self.ifname(), crate::publish::LinkSample::DOWN);
        Ok(())
    }

    /// Resume a suspended PF (issues #792, #793): re-enable the
    /// hardware via [`super::Hardware::resume`] (re-enable every
    /// LAN queue and re-arm interrupts via the `pm` plan), clear
    /// the PFPM arming words and the datapath gate, and republish
    /// link from the cached status sample — the ARQ pump refreshes
    /// it from link-status events once interrupts re-arm.
    /// Resuming a running PF is a no-op. The gate is cleared even
    /// when the hardware lease fails, so a failed device never
    /// wedges the datapath after recovery. See [`Self::suspend`]
    /// for what differs from Linux's
    /// rebuild-on-resume.
    pub fn resume(&self) -> Result<(), I40eError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let result = match self.lease() {
            Some((hw, _)) => {
                let result = hw.resume();
                hw.set_wol_pfpm(false);
                result
            }
            None => Err(I40eError::DeviceFailed),
        };
        self.suspended.store(false, Ordering::Release);
        crate::publish::publish_link(self.ifname(), link_sample(self.link_status()));
        result
    }
}

impl narf_power::device_pm::DevicePmOps for I40eNic {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.suspend()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.resume()
            .map_err(|_| narf_power::device_pm::DevicePmError::DriverError)
    }
}

async fn delay(ms: u64) {
    narf_time::sleep_cycles(narf_time::Deadline::after_ms(ms).remaining_cycles()).await;
}

/// Publication sample for a decoded AQ link status (issue #791):
/// carrier + negotiated speed + module/media state into `iface`
/// metadata. Media is carrier-independent on purpose: a seated
/// SFP+ with no link still publishes `media_available = Some(true)`
/// (and the down sample keeps it), while an empty cage publishes
/// `Some(false)` — the distinction #791's endpoint requires.
/// `phy_type` carries the raw AQ byte and `phy_type_name` its
/// decode from the sourced `I40E_PHY_TYPE_*` table (issue #867);
/// an empty cage has no type to name, so its sample carries
/// `phy_type_name = None` even though the raw byte reads 0x00.
pub(super) fn link_sample(status: LinkStatus) -> crate::publish::LinkSample {
    let media_available = Some(status.media_available);
    let phy_type = Some(status.phy_type);
    let phy_type_name = status
        .media_available
        .then_some(status.phy_type_decoded().name());
    if !status.link_up {
        return crate::publish::LinkSample {
            carrier: false,
            speed_mbps: None,
            duplex: None,
            media_available,
            phy_type,
            phy_type_name,
        };
    }
    let speed_mbps = match status.speed() {
        LinkSpeed::Speed100Mb => Some(100),
        LinkSpeed::Speed1Gb => Some(1000),
        LinkSpeed::Speed2_5Gb => Some(2500),
        LinkSpeed::Speed5Gb => Some(5000),
        LinkSpeed::Speed10Gb => Some(10000),
        LinkSpeed::Speed20Gb => Some(20000),
        LinkSpeed::Speed25Gb => Some(25000),
        LinkSpeed::Speed40Gb => Some(40000),
        LinkSpeed::Unknown => None,
    };
    crate::publish::LinkSample {
        carrier: true,
        speed_mbps,
        duplex: None,
        media_available,
        phy_type,
        phy_type_name,
    }
}

pub(super) fn spawn_pumps(
    device: Arc<I40eNic>,
    rx: Producer<Frame, RX_RING_N>,
    tx: Consumer<Frame, TX_RING_N>,
) {
    // The external ABI remains one SPSC endpoint. Queue workers serialize just
    // try_send; packet copying, completion reclaim and IRQ handling stay per-queue.
    let delivery = Arc::new(IrqSafeSpinLock::new(rx));
    // The vectors are the PF's for its lifetime (recovery resets the same
    // `Interrupts`).
    let (admin, queue_vectors) = match device.lease() {
        Some((hw, _)) => (
            Some(hw.irq().admin_vector()),
            (0..device.queues)
                .map(|q| hw.irq().queue_vector(q))
                .collect(),
        ),
        None => (None, alloc::vec::Vec::new()),
    };
    for queue in 0..device.queues {
        let d = device.clone();
        let rx = delivery.clone();
        let pump = async move {
            queue_pump(d, queue, rx).await;
        };
        // NAPI polls on the CPU that took the queue's interrupt
        // (`i40e_msix_clean_rings` → `napi_schedule_irqoff`), following it
        // when it moves (`i40e_irq_affinity_notify`).
        match queue_vectors.get(queue) {
            Some(&vector) => {
                narf_interrupts::irq_thread::spawn_irq_thread(vector, pump);
            }
            None => {
                narf_scheduler::spawn_with_spec(pump, narf_scheduler::TaskSpec::kernel_any());
            }
        }
    }
    let d = device.clone();
    narf_scheduler::spawn(async move {
        tx_pump(d, tx).await;
    });
    let d = device.clone();
    let pump = async move {
        admin_pump(d).await;
    };
    // `i40e_intr` queues the service task on the per-CPU `i40e_wq`, so the
    // admin queue is cleaned on the CPU the misc vector is delivered to.
    match admin {
        Some(vector) => {
            narf_interrupts::irq_thread::spawn_irq_thread(vector, pump);
        }
        None => {
            narf_scheduler::spawn(pump);
        }
    }
    narf_scheduler::spawn(async move {
        recovery_pump(device).await;
    });
}

async fn recovery_pump(device: Arc<I40eNic>) {
    loop {
        let retired = {
            let mut runtime = device.runtime.lock();
            if runtime
                .hardware
                .as_ref()
                .is_some_and(|hw| hw.irq().failed())
            {
                runtime.status.recovering = true;
                runtime.hardware.take()
            } else {
                None
            }
        };
        let Some(mut retired) = retired else {
            delay(100).await;
            continue;
        };
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  i40e: port {} recovering",
            device.port_num
        );
        // No new leases can be acquired. Existing IRQ waits and AQ commands
        // are bounded; cancellation drops their guards and leases as well.
        while Arc::get_mut(&mut retired).is_none() {
            delay(1).await;
        }
        let mut backoff = 100;
        loop {
            let hardware = Arc::get_mut(&mut retired).unwrap();
            let before = hardware.reset_discarded;
            let result = hardware.recover().await;
            device
                .tx_rejected
                .fetch_add(hardware.reset_discarded - before, Ordering::Relaxed);
            match result {
                Ok(()) => {
                    let generation = {
                        let mut runtime = device.runtime.lock();
                        runtime.status.generation = runtime.status.generation.wrapping_add(1);
                        runtime.status.recovering = false;
                        runtime.status.last_error = None;
                        runtime.hardware = Some(retired);
                        runtime.status.generation
                    };
                    // `i40e_rebuild`: the reset cleared the filters.
                    device.rx_mode_changed.store(true, Ordering::Release);
                    device.sync_rx_mode();
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i40e: port {} recovered (generation {})",
                        device.port_num,
                        generation
                    );
                    break;
                }
                Err(error) => {
                    hardware.irq().fail();
                    {
                        let mut runtime = device.runtime.lock();
                        runtime.status.failed_attempts += 1;
                        runtime.status.last_error = Some(error);
                    }
                    // Retain all DMA, even when reset cannot prove quiescence.
                    // Retry in place; repeated failure cannot leak new buffers.
                    let _ = writeln!(
                        narf_console::Writer,
                        "  i40e: port {} recovery {:?}; retry in {} ms",
                        device.port_num,
                        error,
                        backoff
                    );
                    delay(backoff).await;
                    backoff = (backoff * 2).min(30_000);
                }
            }
        }
    }
}

async fn admin_pump(device: Arc<I40eNic>) {
    let mut refresh = false;
    let mut generation = 0;
    loop {
        let Some((hw, current)) = device.lease() else {
            delay(10).await;
            continue;
        };
        // The registers do not answer in D3.
        if hw.irq().failed() || device.suspended.load(Ordering::Acquire) {
            drop(hw);
            delay(10).await;
            continue;
        }
        if current != generation {
            refresh = false;
            generation = current;
        }
        device.sync_rx_mode();
        let activity = narf_interrupts::wait::wait_for_irq_until(
            hw.irq().admin_vector(),
            narf_time::Deadline::after_ms(100),
        );
        let mut drained = 0;
        while drained < AQ_WORK_LIMIT {
            let Some(event) = hw.poll_arq_event() else {
                break;
            };
            drained += 1;
            refresh |= event.opcode == AqOpcode::GetLinkStatus as u16;
        }
        if refresh {
            if let Ok(link) = hw.refresh_link_async().await {
                refresh = false;
                // Publish the fresh AQ state (issue #791): this event
                // path is the family's link observer — firmware arms
                // link-status events at probe (see the `lse_enabled`
                // warning in probe for the degraded case).
                crate::publish::publish_link(device.ifname(), link_sample(link));
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  i40e: port {} link {} ({})",
                    device.port_num,
                    if link.link_up { "up" } else { "down" },
                    link.speed().label()
                );
            }
        }
        if drained == AQ_WORK_LIMIT {
            narf_scheduler::yield_now().await;
        } else {
            hw.irq().rearm_admin();
            let _ = activity.await;
        }
    }
}

async fn queue_pump(
    device: Arc<I40eNic>,
    index: usize,
    rx: Arc<IrqSafeSpinLock<Producer<Frame, RX_RING_N>>>,
) {
    let mut generation = 0;
    let mut last_clean = 0;
    let mut was_pending = false;
    let mut deadline = narf_time::Deadline::after_ms(250);
    loop {
        let Some((hw, current)) = device.lease() else {
            delay(10).await;
            continue;
        };
        // A suspended PF's queues are disabled and its interrupts
        // masked: idle here instead of re-arming a masked vector or
        // draining a stopped ring (issue #793). The interface gate
        // covers a generation rebuilt while the PF was suspended.
        if hw.irq().failed() || hw.suspended() || device.suspended.load(Ordering::Acquire) {
            drop(hw);
            delay(10).await;
            continue;
        }
        if current != generation {
            was_pending = false;
            generation = current;
        }
        let activity = narf_interrupts::wait::wait_for_irq_until(
            hw.irq().queue_vector(index),
            narf_time::Deadline::after_ms(10),
        );
        let progress = {
            let mut queue = hw.queues[index].lock();
            queue
                .reclaim()
                .map(|()| (queue.tx_progress(), queue.tx_pending()))
        };
        let Ok((clean, pending)) = progress else {
            hw.irq().fail();
            continue;
        };
        if !pending || !was_pending || clean != last_clean {
            deadline = narf_time::Deadline::after_ms(250);
        } else if deadline.expired() {
            hw.irq().fail();
            continue;
        }
        last_clean = clean;
        was_pending = pending;
        let mut drained = 0;
        while drained < ring::RING_LEN {
            if hw.irq().failed() {
                break;
            }
            // Zero-copy (P-F): take the device-filled DMA buffer straight out
            // of the RX slot as a Frame (refilling the slot), no copy into a
            // Vec and then a freshly-allocated frame.
            // SAFETY: hardware lease prevents reset and DMA reclamation.
            let packet = unsafe { hw.queues[index].lock().receive_frame(&hw.csr) };
            let Some(packet) = packet else {
                break;
            };
            drained += 1;
            let delivered = if let Some((buffer, len, meta)) = packet {
                let mut frame = Frame::new(buffer, len as u32);
                let mut meta = meta;
                if meta.timestamp_ns.is_none() {
                    meta.timestamp_ns = device.ptp_rx_timestamp_ns();
                }
                frame.set_rx_meta(meta);
                // RX fan-out (issue #784), e1000's `dispatch_rx_frame`
                // shape via the shared helper: an attached ring
                // consumer gets a pristine pre-dispatch copy; the
                // original goes to the kernel stack in place. i40e
                // exposes its RX consumer directly through `rx_ring()`
                // (no take-into-static moment to hook), so attach is
                // observed here instead: the consumer slot is `Some`
                // from construction until a consumer takes it, and
                // Stage-3 consumers never hand it back. The mirror is
                // non-blocking — a full ring drops its copy, never
                // the stack's packet — so a mirror failure is not an
                // RX drop; `delivered` tracks the stack dispatch.
                let mirror_attached = device.rx_ipc_ring.lock().is_none();
                crate::publish::dispatch_rx(
                    device.ifname(),
                    &mut frame,
                    mirror_attached,
                    |mirror| {
                        let _ = rx.lock().try_send(mirror);
                    },
                );
                true
            } else {
                false
            };
            if !delivered {
                device.rx_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        if drained == ring::RING_LEN {
            narf_scheduler::yield_now().await;
        } else {
            hw.irq().rearm_queue(index);
            let _ = activity.await;
        }
    }
}

async fn tx_pump(device: Arc<I40eNic>, mut tx: Consumer<Frame, TX_RING_N>) {
    while let Ok(frame) = tx.recv().await {
        // Zero-copy (P-F): hand the frame's own DMA buffer to the ring instead
        // of copying its payload into a freshly-allocated one. The buffer is
        // threaded through the retry loop and handed back on a ring-full so a
        // retry never loses it; it is retained by the ring on success.
        let queue = device.rss.tx_queue(frame.payload(), device.queues);
        let meta = frame.tx_meta();
        let (mut buf, off, flen) = frame.into_parts_with_offset();
        let (off, flen) = (off as usize, flen as usize);
        let mut deadline = narf_time::Deadline::after_ms(250);
        let mut generation = 0;
        loop {
            let Some((hw, current)) = device.lease() else {
                delay(10).await;
                continue;
            };
            // A suspended PF's queues are disabled: idle here instead
            // of submitting to a stopped ring (issue #793), and stay
            // idle on a generation rebuilt while the PF was suspended.
            if hw.irq().failed() || hw.suspended() || device.suspended.load(Ordering::Acquire) {
                drop(hw);
                delay(10).await;
                continue;
            }
            if current != generation {
                deadline = narf_time::Deadline::after_ms(250);
                generation = current;
            }
            let activity = narf_interrupts::wait::wait_for_irq_until(
                hw.irq().queue_vector(queue),
                narf_time::Deadline::after_ms(10),
            );
            match hw.transmit_frame(buf, off, flen, meta, queue) {
                Ok(()) => break,
                Err((I40eError::TxRingFull, returned)) => {
                    buf = returned;
                    if deadline.expired() {
                        hw.irq().fail();
                    } else {
                        let _ = activity.await;
                    }
                }
                Err((I40eError::DeviceFailed | I40eError::InvalidTxHead, returned)) => {
                    buf = returned;
                }
                Err((_, _dropped)) => {
                    device.tx_rejected.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }
        narf_scheduler::yield_now().await;
    }
}

impl Hardware {
    /// Called only on an unpublished, exclusively owned hardware generation.
    async fn recover(&mut self) -> Result<(), I40eError> {
        self.interrupts.as_mut().unwrap().quiesce();
        self.link_state.store(0, Ordering::Release);
        self.reset_async().await?;
        // This successful reset is the only authorization to recycle DMA.
        for queue in self.queues.iter() {
            // SAFETY: all leases drained and the reset completed above.
            self.reset_discarded += unsafe { queue.lock().reset_after_quiesce() };
        }
        // SAFETY: owned BAR mapping, reset has completed.
        let allocation = unsafe { self.csr.read32(REG_PFLAN_QALLOC) };
        let (base, last) = ring::decode_qalloc(allocation);
        if allocation & (1 << 31) == 0 || last < base || last - base + 1 < self.queues.len() as u16
        {
            return Err(I40eError::NoQueuesAllocated);
        }
        self.base_queue = base;
        // Re-read HMC geometry after a possible global reset. Old backing is
        // freed only now, when hardware is known quiescent.
        // SAFETY: owned CSR mapping; this allocates unpublished backing.
        let hmc = unsafe {
            hmc::LanHmc::alloc(
                &self.dma_device,
                &self.csr,
                self.pf_id,
                self.queues.len() as u32,
                self.queues.len() as u32,
            )?
        };
        // SAFETY: confirmed reset stopped access to old HMC; replace exactly once.
        unsafe {
            ManuallyDrop::drop(&mut self.hmc);
        }
        self.hmc = ManuallyDrop::new(hmc);
        for i in 0..AQ_RING_LEN as usize {
            let mut descriptor = AqDesc {
                flags: AQ_FLAG_BUF | AQ_FLAG_LB,
                datalen: AQ_BUF_BYTES as u16,
                ..AqDesc::default()
            };
            set_desc_buf_addr(&mut descriptor, self.arq_bufs[i].dma_addr().raw());
            // SAFETY: quiescent DMA rings; old completion bits must not survive.
            unsafe {
                write_desc(&self.atq, i, AqDesc::default());
                write_desc(&self.arq, i, descriptor);
            }
        }
        *self.atq_next.lock() = 0;
        *self.arq_ntc.lock() = 0;
        self.atq_busy.store(false, Ordering::Release);
        self.interrupts.as_mut().unwrap().reset_complete();
        self.initialize(true)?;
        // The rebuild re-enabled every queue and re-armed interrupts,
        // so this generation is no longer quiesced for suspend. A PF
        // still suspended at the interface stays gated there
        // (`I40eNic::suspended`, which the pumps also honor).
        self.suspended.store(false, Ordering::Release);
        Ok(())
    }
    async fn reset_async(&self) -> Result<(), I40eError> {
        // SAFETY: BAR0 owned; all register offsets checked at probe.
        let grstdel = unsafe { self.csr.read32(REG_GLGEN_RSTCTL) } & GLGEN_RSTCTL_GRSTDEL_MASK;
        let budget = global_reset_budget_ms(grstdel);
        let interval = narf_time::Deadline::after_ms(1).remaining_cycles();
        narf_time::poll_bit_async(
            // SAFETY: owned BAR0; status is read-only.
            || unsafe { self.csr.read32(REG_GLGEN_RSTAT) } & GLGEN_RSTAT_DEVSTATE_MASK == 0,
            interval,
            narf_time::Deadline::after_ms(budget),
        )
        .await
        .map_err(|_| I40eError::GlobalResetTimeout)?;
        narf_time::poll_bit_async(
            // SAFETY: owned BAR0; status is read-only.
            || unsafe { self.csr.read32(REG_GLNVM_ULD) } & GLNVM_ULD_READY == GLNVM_ULD_READY,
            interval,
            narf_time::Deadline::after_ms(NVM_READY_MAX_MS),
        )
        .await
        .map_err(|_| I40eError::NvmNotReady)?;
        // SAFETY: exclusive unpublished PF; request only its own reset.
        unsafe {
            self.csr.write32(
                REG_PFGEN_CTRL,
                self.csr.read32(REG_PFGEN_CTRL) | PFGEN_CTRL_PFSWR,
            );
        }
        dma_barrier();
        narf_time::poll_bit_async(
            // SAFETY: same live mapping throughout the bounded reset wait.
            || unsafe {
                self.csr.read32(REG_PFGEN_CTRL) & PFGEN_CTRL_PFSWR == 0
                    && self.csr.read32(REG_GLGEN_RSTAT) & GLGEN_RSTAT_DEVSTATE_MASK == 0
                    && self.csr.read32(REG_GLNVM_ULD) & GLNVM_ULD_READY == GLNVM_ULD_READY
            },
            interval,
            narf_time::Deadline::after_ms(PF_RESET_MAX_MS),
        )
        .await
        .map_err(|_| I40eError::PfResetTimeout)
    }
}

#[path = "runtime_tests.rs"]
mod tests;
