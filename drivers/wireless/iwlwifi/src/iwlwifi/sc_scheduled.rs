// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Retained firmware periodic-scan owner. A netlink waiter owns neither
//! the autonomous emitter nor the DMA necessary to stop it.
use super::*;
use narf_wireless::ap_control::{RadioControlAuthority, RadioEventAuthority};
use narf_wireless::SchedScanRequest;

use super::super::native_band::Channel;
use super::super::scheduled_wire as wire;
use narf_lib::tcb_arena::TcbArc;

pub(super) struct Owner {
    event: RadioEventAuthority,
    request: SchedScanRequest,
    channels: Vec<super::super::native_band::Channel>,
    cancel: Arc<AtomicBool>,
    epoch: u64,
    results: Vec<(BssInfo, Vec<u8>)>,
    // MVM periodic scan remains idle-only; MLD uses the existing home link.
    associated: bool,
    scan: Option<super::super::mld_policy::ScanAuthority>,
}

/// Clone under State, check the actual source without State, then match the
/// same private owner after reacquiring State. No shared callback can recurse
/// into a native lock, and a successor can never inherit an earlier result.
pub(super) struct Currentness {
    event: RadioEventAuthority,
    cancel: Arc<AtomicBool>,
    epoch: u64,
}
impl Currentness {
    pub(super) fn current(&self, device: &Device) -> bool {
        !self.cancel.load(Ordering::Acquire) && self.event.check_for(device).is_ok()
    }
    pub(super) fn matches(&self, state: &State) -> bool {
        state.scheduled.as_ref().is_some_and(|owner| {
            owner.epoch == self.epoch && Arc::ptr_eq(&owner.cancel, &self.cancel)
        })
    }
}

struct Reply {
    result: Option<Result<(), i32>>,
    waker: Option<Waker>,
}
struct Waiter {
    reply: Arc<IrqSafeSpinLock<Reply>>,
    cancel: Arc<AtomicBool>,
    consumed: bool,
}
impl Future for Waiter {
    type Output = Result<(), i32>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = {
            let mut reply = self.reply.lock();
            match reply.result.take() {
                Some(result) => Some(result),
                None => {
                    reply.waker = Some(cx.waker().clone());
                    None
                }
            }
        };
        if let Some(result) = result {
            self.consumed = true;
            Poll::Ready(result)
        } else {
            Poll::Pending
        }
    }
}
impl Drop for Waiter {
    fn drop(&mut self) {
        if !self.consumed {
            self.cancel.store(true, Ordering::Release);
        }
    }
}

pub(super) struct Publication {
    event: RadioEventAuthority,
    source: super::super::runtime::source::Fence,
    epoch: u64,
    generation: Arc<super::super::scheduled_epoch::Epoch>,
    cancel: Arc<AtomicBool>,
    policy: Option<super::super::mld_policy::Authority>,
    results: Option<Vec<(BssInfo, Vec<u8>)>>,
}
impl Publication {
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn epoch_for_test(&self) -> u64 {
        self.epoch
    }
    pub(super) fn publish(self) {
        let _ = self.generation.publish(self.epoch, || {
            self.source.invoke(|| {
                if self.cancel.load(Ordering::Acquire) {
                    return Err("Intel scheduled request canceled before publication");
                }
                if let Some(policy) = &self.policy {
                    policy.check()?;
                }
                if let Some(results) = self.results {
                    self.event.scheduled_scan_results_with_bss(results)
                } else {
                    self.event.scheduled_scan_stopped()
                }
                .map_err(|_| "Intel scheduled scan source closed before publication")
            })
        });
    }
}

impl Device {
    pub(super) fn scheduled_support(&self) -> narf_wireless::SchedScanSupport {
        narf_wireless::SchedScanSupport {
            max_match_sets: 8,
            max_ssids: 20,
            max_ie_len: 256,
            max_scan_plans: 2,
            max_plan_interval_secs: 65535,
            max_plan_iterations: 254,
            max_frequencies: (self.channels.len() + self.six_channels.len()) as u16,
            random_mac: true,
        }
    }

    pub(super) async fn scheduled_control(
        &self,
        authority: &RadioControlAuthority,
        request: Option<SchedScanRequest>,
    ) -> Result<(), i32> {
        authority.check_for(self).map_err(|_| 1)?;
        authority.require_mode(2).map_err(|_| 1)?;
        authority.require_link().map_err(|_| 1)?;
        if !authority.has_reservation() {
            return Err(1);
        }
        let device = self.me.upgrade().ok_or(19)?;
        let mut slot = self.control.try_lock().ok_or(16)?;
        if slot.is_some() {
            return Err(16);
        }
        let reply = Arc::new(IrqSafeSpinLock::new(Reply {
            result: None,
            waker: None,
        }));
        let cancel = Arc::new(AtomicBool::new(false));
        let retained = authority.clone();
        let completion = reply.clone();
        let abandoned = cancel.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            let result = if let Some(request) = request {
                device
                    .start_scheduled(&mut state, &retained, request, abandoned)
                    .await
            } else {
                // A stop attempt survives caller/source revocation. The
                // native owner must still resolve its UID and transport.
                device.retire_scheduled(&mut state).await.map_err(|_| 5)
            };
            let waker = {
                let mut reply = completion.lock();
                reply.result = Some(result);
                reply.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }));
        drop(slot);
        let mut waiter = Box::pin(Waiter {
            reply,
            cancel,
            consumed: false,
        });
        poll_fn(|cx| {
            let _ = self.poll_control(cx);
            waiter.as_mut().poll(cx)
        })
        .await
    }

    async fn start_scheduled(
        &self,
        state: &mut State,
        authority: &RadioControlAuthority,
        request: SchedScanRequest,
        cancel: Arc<AtomicBool>,
    ) -> Result<(), i32> {
        authority.check_for(self).map_err(|_| 1)?;
        authority.require_link().map_err(|_| 1)?;
        if self.closing.load(Ordering::Acquire)
            || state.scheduled.is_some()
            || state.hardware.p2p_started()
        {
            return Err(16);
        }
        let associated = state.connection.is_some();
        if associated
            && (!state.hardware.uses_mld_station_protocol()
                || state
                    .connection
                    .as_ref()
                    .is_some_and(|c| !c.authorized || c.mlo_scan_running()))
        {
            // An internal MLO scan holds the firmware scan slot (Linux
            // returns EBUSY for a second scan of the same type slot).
            // Linux mvm/mac80211 requires cfg.idle. Only the admitted MLD
            // consumer supports concurrent serving-link periodic scanning.
            return Err(16);
        }
        if state.needs_reset || state.hardware.is_failed() {
            self.recover(state).await.map_err(|_| 5)?;
            // Recovery replaces the generation. An old request cannot arm
            // new firmware merely because the interface name stayed equal.
            authority.check_for(self).map_err(|_| 1)?;
        }
        let channels = self.scheduled_channels(&request)?;
        let local = self.scheduled_address(&request)?;
        // Pure structural preflight precedes the first native mutation.
        let profile = wire::profiles(&request.matches).map_err(|_| 22)?;
        let version = state.hardware.version(1, 0xd).ok_or(95)?.0;
        wire::request_channels(
            version,
            &channels,
            &alloc::vec![false;channels.len()],
            local,
            self.phy,
            &request,
        )
        .map_err(|_| 22)?;
        let epoch = self.scan_generation.begin().map_err(|_| 1)?;
        let event = authority.event_authority().map_err(|_| 1)?;
        let home = state
            .connection
            .as_ref()
            .map(Connection::regulatory_program);
        let scan = if associated {
            let domain = self.policy.snapshot().map_err(|_| 1)?;
            Some(
                super::super::mld_policy::ScanAuthority::new(
                    self.policy.transaction(&domain).map_err(|_| 1)?,
                    self.me.clone(),
                    event.clone(),
                    cancel.clone(),
                )
                .map_err(|_| 1)?,
            )
        } else {
            None
        };
        state.needs_reset = true;
        state.stop_completed = false;
        let result = {
            let hw = &mut state.hardware;
            let native = self.scheduled_firmware_start(
                hw,
                &channels,
                &request,
                local,
                &profile,
                version,
                home.as_ref().zip(scan.as_ref()),
            );
            let mut native = Box::pin(native);
            poll_fn(|cx| {
                if cancel.load(Ordering::Acquire)
                    || authority.check_for(self).is_err()
                    || authority.require_link().is_err()
                {
                    return Poll::Ready(Err("Intel scheduled start lost its actual request owner"));
                }
                native.as_mut().poll(cx)
            })
            .await
        };
        if result.is_err() {
            self.stop_locked(state).await;
            return Err(5);
        }
        state.scheduled = Some(Owner {
            event,
            request,
            channels,
            cancel,
            epoch,
            results: Vec::new(),
            associated,
            scan,
        });
        state.needs_reset = false;
        Ok(())
    }

    /// The firmware start of a scheduled scan, also the WoWLAN net-detect
    /// scan (`scheduled_start::firmware_start`). `home` is the serving link
    /// of an associated MLD station and its scan authority.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn scheduled_firmware_start(
        &self,
        hw: &mut Hardware,
        channels: &[Channel],
        request: &SchedScanRequest,
        local: [u8; 6],
        profile: &[u8],
        version: u8,
        home: Option<(
            &super::super::mld_policy::Program,
            &super::super::mld_policy::ScanAuthority,
        )>,
    ) -> Result<(), &'static str> {
        let home = match home {
            Some((program, scan)) => Some((
                program,
                super::super::mld_policy::Authority::StationAndScan {
                    home: self.policy.bind(program.clone())?,
                    scan: scan.clone(),
                },
            )),
            None => None,
        };
        super::super::scheduled_start::firmware_start(
            hw,
            &self.policy,
            self.phy,
            channels,
            request,
            local,
            profile,
            version,
            home,
        )
        .await
    }

    /// The scan channels of a scheduled request
    /// (`scheduled_start::channels`).
    pub(super) fn scheduled_channels(
        &self,
        request: &SchedScanRequest,
    ) -> Result<Vec<Channel>, i32> {
        super::super::scheduled_start::channels(&self.channels, &self.six_channels, request)
    }

    /// The probe source address (`scheduled_start::address`).
    pub(super) fn scheduled_address(&self, request: &SchedScanRequest) -> Result<[u8; 6], i32> {
        super::super::scheduled_start::address(self.mac, request)
    }

    /// Forced transport retirement must close copied passive results too:
    /// their firmware/caller grants can remain current after the scanner is
    /// stopped. Cancellation and the private gate precede dropping ownership.
    pub(super) fn abandon_scheduled(&self, state: &mut State) {
        if let Some(owner) = state.scheduled.take() {
            owner.cancel.store(true, Ordering::Release);
            // A live START reserved its retirement before publication. Even
            // exhaustion cannot reopen a copy because cancellation is sticky.
            let _ = self.scan_generation.retire();
        }
    }

    /// RF authority may have vanished. Stopping does not need permission
    /// to emit; executable/PCI command scopes remain checked. If those or
    /// the native UID proof fail, perform the independent physical stop.
    pub(super) async fn retire_scheduled(&self, state: &mut State) -> Result<(), &'static str> {
        let Some(owner) = state.scheduled.take() else {
            return Ok(());
        };
        owner.cancel.store(true, Ordering::Release);
        // Removing scan authority must not invalidate live home captures. The
        // original serving program still proves every unchanged station fact.
        let restored = if owner.associated {
            self.install_station_policy(state)
        } else {
            state.hardware.clear_rf_policy();
            Ok(())
        };
        if let Some(scan) = &owner.scan {
            scan.invalidate();
        }
        let result = async {
            restored?;
            abort_scheduled_scan(&mut state.hardware, owner.associated).await
        }
        .await;
        // A queued result retains an epoch, not permission after retirement.
        let generation = self.scan_generation.retire();
        let result = result.and_then(|()| generation.map(|_| ()));
        if result.is_err() {
            self.stop_locked(state).await;
        }
        drop(owner);
        result
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn scheduled_step(self: &TcbArc<Self>, state: &mut State) -> Vec<Publication> {
        self.scheduled_step_with_budget(state).0
    }
    pub(super) fn scheduled_step_with_budget(
        self: &TcbArc<Self>,
        state: &mut State,
    ) -> (Vec<Publication>, usize) {
        let mut publications = Vec::new();
        let Some(owner) = state.scheduled.as_mut() else {
            return (publications, 0);
        };
        // The actual event/socket check ran outside State in step_owned and
        // was matched to this exact epoch after reacquiring State.
        let lost = owner.cancel.load(Ordering::Acquire);
        if lost {
            self.start_scheduled_retirement();
            return (publications, 0);
        }
        let super::super::scheduled_start::Pass {
            stopped,
            publish,
            malformed,
            inspected: index,
        } = super::super::scheduled_start::drain(
            &mut state.hardware,
            owner.associated,
            &owner.channels,
            &owner.request,
            &mut state.beacons,
            &mut owner.results,
        );
        if malformed {
            self.start_repair(state);
            return (publications, 0);
        }
        let epoch = if stopped {
            match self.scan_generation.retire() {
                Ok(epoch) => epoch,
                Err(_) => {
                    self.start_repair(state);
                    return (publications, 0);
                }
            }
        } else {
            owner.epoch
        };
        if publish && !owner.results.is_empty() || stopped {
            publications.push(Publication {
                event: owner.event.clone(),
                source: self.source.clone(),
                epoch,
                generation: self.scan_generation.clone(),
                cancel: owner.cancel.clone(),
                policy: if stopped {
                    None
                } else {
                    state.hardware.rf_policy_clone()
                },
                results: if stopped {
                    None
                } else {
                    Some(owner.results.clone())
                },
            });
        }
        if stopped {
            let owner = state.scheduled.take().unwrap();
            let restored = if owner.associated {
                self.install_station_policy(state)
            } else {
                state.hardware.clear_rf_policy();
                Ok(())
            };
            if let Some(scan) = &owner.scan {
                scan.invalidate();
            }
            if restored.is_err() {
                publications.clear();
                self.start_repair(state);
            }
        }
        // Only this preserved prefix has been inspected for scan records.
        // The station may consume that prefix; a later UID notification or
        // BSS must stay queued for the next scan pass, never fall through to
        // Connection's unrelated packet decoder.
        (publications, index)
    }
    pub(super) fn scheduled_currentness(&self, state: &State) -> Option<Currentness> {
        state.scheduled.as_ref().map(|owner| Currentness {
            event: owner.event.clone(),
            cancel: owner.cancel.clone(),
            epoch: owner.epoch,
        })
    }
    pub(super) fn station_policy_with_scan(
        &self,
        state: &State,
        home: super::super::mld_policy::Fence,
    ) -> super::super::mld_policy::Authority {
        if let Some(scan) = state
            .scheduled
            .as_ref()
            .and_then(|owner| owner.scan.clone())
        {
            super::super::mld_policy::Authority::StationAndScan { home, scan }
        } else {
            super::super::mld_policy::Authority::Station(home)
        }
    }
    pub(super) fn start_scheduled_retirement(self: &TcbArc<Self>) {
        let Some(mut control) = self.control.try_lock() else {
            return;
        };
        if control.is_some() {
            return;
        }
        let device = self.clone();
        *control = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            let _ = device.retire_scheduled(&mut state).await;
        }));
    }
}

pub(super) use super::super::scheduled_start::abort as abort_scheduled_scan;
