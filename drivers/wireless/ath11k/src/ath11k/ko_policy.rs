//! Decisions the module build (`ath11k.ko`, `iface_module.rs`) takes,
//! kept free of the KABI so the built-in kernel tests can pin them against
//! Linux. The module binds only WCN6855 (`pci_kabi.rs`), so the hardware
//! facts here are that chip's `ath11k_hw_params` entry (Linux
//! `drivers/net/wireless/ath/ath11k/core.c`, `ATH11K_HW_WCN6855_HW21`,
//! core.c:489-578).

use super::mac::Disconnect;
use super::mac_frame as frame;

/// What the station reports once a firmware restart completed.
///
/// WCN6855 has `.support_fw_mac_sequence = true` (core.c:571): the
/// firmware owns the 802.11 sequence counter, which restarts from zero
/// with the firmware, so the AP would discard the station's frames as
/// duplicates. Linux `ath11k_mac_op_reconfig_complete` (mac.c:9284-9288)
/// therefore calls `ieee80211_hw_restart_disconnect` for every up STA vif,
/// and mac80211's work runs `ieee80211_sta_connection_lost(sdata,
/// WLAN_REASON_UNSPECIFIED, true)` (mlme.c:8907-8913): a locally generated
/// deauthentication that cfg80211 reports to userspace, which reconnects.
/// A station that was not associated reports nothing.
pub fn restart_disconnect(sta_up: bool, bssid: [u8; 6]) -> Option<Disconnect> {
    sta_up.then_some(Disconnect {
        reason: frame::WLAN_REASON_UNSPECIFIED,
        from_ap: false,
        deauth: true,
        bssid,
    })
}

/// `narf_register_device_pm` events and the in-progress answer
/// (`modules/src/module_pm.rs`).
pub mod pm {
    /// Prepare for system sleep; `arg` is the ACPI target (0, 3, 4).
    pub const SUSPEND: u32 = 1;
    /// Undo a completed SUSPEND.
    pub const RESUME: u32 = 2;
    /// Reboot or power-off.
    pub const SHUTDOWN: u32 = 3;
    /// "Started or still running; call again."
    pub const IN_PROGRESS: i32 = 1;
}

const EBUSY: i32 = -16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PmOp {
    Idle,
    Running(u32),
    Done(u32, i32),
}

/// The module side of the polled suspend/resume protocol: the kernel calls
/// the device PM callback again about every millisecond while it answers
/// [`pm::IN_PROGRESS`]. The first call for a phase starts its work (on the
/// module's executor), which reports its errno through [`Self::finish`];
/// the next call collects it. A call for another phase while one is still
/// running is `-EBUSY` (a retryable suspend abort, `module_pm.rs`).
#[derive(Debug)]
pub struct PolledPm {
    state: crate::ath11k::platform::IrqSafeSpinLock<PmOp>,
}

impl PolledPm {
    pub const fn new() -> Self {
        Self {
            state: crate::ath11k::platform::IrqSafeSpinLock::new(PmOp::Idle),
        }
    }

    /// One callback for `event`. `start` runs once per phase, without the
    /// state lock held, and must lead to exactly one [`Self::finish`].
    pub fn poll(&self, event: u32, start: impl FnOnce()) -> i32 {
        {
            let mut state = self.state.lock();
            match *state {
                PmOp::Idle => *state = PmOp::Running(event),
                PmOp::Running(e) if e == event => return pm::IN_PROGRESS,
                PmOp::Done(e, rc) if e == event => {
                    *state = PmOp::Idle;
                    return rc;
                }
                _ => return EBUSY,
            }
        }
        start();
        // The work may have completed synchronously.
        let mut state = self.state.lock();
        match *state {
            PmOp::Done(e, rc) if e == event => {
                *state = PmOp::Idle;
                rc
            }
            _ => pm::IN_PROGRESS,
        }
    }

    /// The phase's work ended with `rc` (0 or a negative errno). Ignored
    /// unless that phase is the one running.
    pub fn finish(&self, event: u32, rc: i32) {
        let mut state = self.state.lock();
        if *state == PmOp::Running(event) {
            *state = PmOp::Done(event, rc);
        }
    }
}

impl Default for PolledPm {
    fn default() -> Self {
        Self::new()
    }
}

/// The module TX pump's wakeup. Built in, `ieee80211_subif_start_xmit`
/// queues a frame and mac80211's `wake_tx_queue` → `drv_tx` runs at once
/// (dp_tx.c). A module's stack callback cannot run the transmit (it is
/// async and the callback is synchronous), so it rings this doorbell and
/// the pump, parked on [`Doorbell::wait`] while its queue is empty, runs at
/// the executor's next pass instead of re-arming a 1 ms timer forever.
#[derive(Debug)]
pub struct Doorbell {
    rung: core::sync::atomic::AtomicBool,
    waker: crate::ath11k::platform::IrqSafeSpinLock<Option<core::task::Waker>>,
}

impl Doorbell {
    pub const fn new() -> Self {
        Self {
            rung: core::sync::atomic::AtomicBool::new(false),
            waker: crate::ath11k::platform::IrqSafeSpinLock::new(None),
        }
    }

    /// Work arrived: wake the waiter (or let the next wait return at once).
    pub fn ring(&self) {
        self.rung.store(true, core::sync::atomic::Ordering::Release);
        let waker = self.waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Completes once [`Self::ring`] was called after the previous wait.
    pub fn wait(&self) -> DoorbellWait<'_> {
        DoorbellWait(self)
    }
}

impl Default for Doorbell {
    fn default() -> Self {
        Self::new()
    }
}

/// [`Doorbell::wait`]'s future.
#[derive(Debug)]
#[must_use = "futures do nothing unless polled"]
pub struct DoorbellWait<'a>(&'a Doorbell);

impl core::future::Future for DoorbellWait<'_> {
    type Output = ();
    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        use core::sync::atomic::Ordering;
        let bell = self.0;
        if bell.rung.swap(false, Ordering::AcqRel) {
            return core::task::Poll::Ready(());
        }
        *bell.waker.lock() = Some(cx.waker().clone());
        // A ring between the swap and the store either saw no waker and
        // left the bit, or took the waker we just stored.
        if bell.rung.swap(false, Ordering::AcqRel) {
            return core::task::Poll::Ready(());
        }
        core::task::Poll::Pending
    }
}

impl Doorbell {
    /// Forget a ring nobody waited for (a new operation starts clean).
    pub fn clear(&self) {
        self.rung
            .store(false, core::sync::atomic::Ordering::Release);
    }

    /// Run `inner` until it completes (`Some`) or this doorbell rings
    /// (`None`; `inner` is dropped by the caller). The module uses it to
    /// abort a scan: dropping the MAC scan future leaves its `ScanLease`
    /// to request the firmware scan stop (`ath11k_scan_abort`), which the
    /// runtime loop then sends.
    pub fn until_rung<F: core::future::Future>(&self, inner: F) -> UntilRung<'_, F> {
        UntilRung {
            bell: self,
            inner: alloc::boxed::Box::pin(inner),
        }
    }
}

/// [`Doorbell::until_rung`]'s future.
#[must_use = "futures do nothing unless polled"]
pub struct UntilRung<'a, F> {
    bell: &'a Doorbell,
    inner: core::pin::Pin<alloc::boxed::Box<F>>,
}

impl<F> core::fmt::Debug for UntilRung<'_, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UntilRung").finish_non_exhaustive()
    }
}

impl<F: core::future::Future> core::future::Future for UntilRung<'_, F> {
    type Output = Option<F::Output>;
    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<F::Output>> {
        let mut wait = self.bell.wait();
        if core::pin::Pin::new(&mut wait).poll(cx).is_ready() {
            return core::task::Poll::Ready(None);
        }
        self.inner.as_mut().poll(cx).map(Some)
    }
}

/// `SCAN_REQUEST` flag bits (`wireless/src/module_host.rs`).
pub mod scan_flag {
    pub const ACTIVE: u8 = 0x01;
    /// `NL80211_SCAN_FLAG_COLOCATED_6GHZ`.
    pub const COLOCATED_6GHZ: u8 = 0x02;
    /// `NL80211_SCAN_FLAG_RANDOM_ADDR`: `addr[6] | mask[6]` after the IEs.
    pub const RANDOM_ADDR: u8 = 0x04;
}

/// Decode the WIFI v2 host's `SCAN_REQUEST`:
///
/// ```text
/// flags u8 | frequency_count u8 | ssid_count u8 | reserved u8
/// | ie_len u16 | reserved u16 | frequencies u32[] | ssids (len u8 + bytes)[] | ies
/// | [addr[6] mask[6] when RANDOM_ADDR]
/// ```
///
/// The colocated-6 GHz and random-address flags reach the MAC's scan the
/// way nl80211 hands them to the built-in netdev: Linux ath11k's
/// `ath11k_mac_op_hw_scan` sets `WMI_SCAN_ADD_SPOOFED_MAC_IN_PROBE_REQ`
/// with the address/mask, and scans non-PSC 6 GHz channels only after an
/// RNR for `NL80211_SCAN_FLAG_COLOCATED_6GHZ` (mac.c hw_scan). `None` for a
/// record shorter than its counts say.
pub fn decode_scan_request(b: &[u8]) -> Option<narf_wireless::ScanRequest> {
    if b.len() < 8 {
        return None;
    }
    let flags = b[0];
    let (n_freq, n_ssid) = (usize::from(b[1]), usize::from(b[2]));
    let ie_len = usize::from(u16::from_le_bytes([b[4], b[5]]));
    let mut at = 8;
    let mut frequencies_mhz = alloc::vec::Vec::with_capacity(n_freq);
    for _ in 0..n_freq {
        let f = b.get(at..at + 4)?;
        frequencies_mhz.push(u32::from_le_bytes([f[0], f[1], f[2], f[3]]));
        at += 4;
    }
    let mut ssids = alloc::vec::Vec::with_capacity(n_ssid);
    for _ in 0..n_ssid {
        let len = usize::from(*b.get(at)?);
        ssids.push(b.get(at + 1..at + 1 + len)?.to_vec());
        at += 1 + len;
    }
    let extra_ies = b.get(at..at + ie_len)?.to_vec();
    at += ie_len;
    let random_mac = if flags & scan_flag::RANDOM_ADDR != 0 {
        let r = b.get(at..at + 12)?;
        let mut addr = [0u8; 6];
        let mut mask = [0u8; 6];
        addr.copy_from_slice(&r[..6]);
        mask.copy_from_slice(&r[6..]);
        Some(narf_wireless::scan::ScanRandomMac { addr, mask })
    } else {
        None
    };
    Some(narf_wireless::ScanRequest {
        ssids,
        frequencies_mhz,
        channels: alloc::vec::Vec::new(),
        active: flags & scan_flag::ACTIVE != 0,
        random_mac,
        colocated_6ghz: flags & scan_flag::COLOCATED_6GHZ != 0,
        duration_tu: None,
        duration_mandatory: false,
        extra_ies,
    })
}

/// `IEEE80211_SCAN_RESULT_EXPIRE` (net/wireless/scan.c:78): a cached BSS
/// older than this is not used for a connection.
pub const SCAN_RESULT_EXPIRE_MS: u64 = 30_000;

/// What a `CONNECT` without a BSSID needs from a BSS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnSecurity {
    /// No privacy.
    Open,
    /// The in-driver WPA2 4-way handshake: an RSN BSS with a PSK AKM.
    Psk,
    /// The in-driver SAE: a BSS whose RSNE offers AKM 8, transition mode
    /// included.
    Sae,
}

/// The BSS a `CONNECT` without a BSSID uses: cfg80211's
/// `cfg80211_get_conn_bss` → `__cfg80211_get_bss` (scan.c:1599-1648)
/// matches the SSID and the requested privacy, the channel when one was
/// given, and skips results older than [`SCAN_RESULT_EXPIRE_MS`]. With no
/// match, cfg80211 scans for the SSID first (`cfg80211_conn_scan`,
/// sme.c), which the caller does when this returns `None` over a fresh
/// scan.
///
/// The module's supplicant runs the handshake itself, as a FullMAC
/// firmware does, so the security filter is finer than cfg80211's privacy
/// bit: the BSS must offer the AKM the in-driver SME will run.
/// `offers_sae` reports AKM 8 from the BSS's RSNE.
///
/// LINUX-GAP: among several matches `__cfg80211_get_bss` returns the first
/// in its list (insertion order). The module takes the strongest, which
/// is what the in-driver SME's firmware-style selection did before.
pub fn select_bss(
    scan: &[narf_wireless::BssInfo],
    ssid: &[u8],
    frequency_mhz: u32,
    security: ConnSecurity,
    offers_sae: impl Fn(&narf_wireless::BssInfo) -> bool,
) -> Option<([u8; 6], u32)> {
    use narf_wireless::scan::BssSecurity;
    scan.iter()
        .filter(|b| b.ssid == ssid)
        .filter(|b| frequency_mhz == 0 || b.frequency_mhz == frequency_mhz)
        .filter(|b| match security {
            ConnSecurity::Open => matches!(b.security, BssSecurity::Open),
            ConnSecurity::Psk => matches!(b.security, BssSecurity::Wpa2),
            ConnSecurity::Sae => {
                matches!(b.security, BssSecurity::Wpa3)
                    || (matches!(b.security, BssSecurity::Wpa2) && offers_sae(b))
            }
        })
        .max_by_key(|b| b.rssi)
        .map(|b| (b.bssid, b.frequency_mhz))
}
