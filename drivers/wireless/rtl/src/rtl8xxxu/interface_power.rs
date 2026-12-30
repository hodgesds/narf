// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.

//! Original-receiver ndo_open/ndo_stop with scheduler-owned native USB work.
use super::*;
use crate::platform::lib::tcb_arena::TcbArc;
use crate::platform::lib::tcb_arena::TcbWeak;
use crate::platform::net::iface::{NetIfaceSnapshot, OpenStopEvent, OpenStopTarget};

pub(super) struct Admin {
    binding: Option<NetIfaceSnapshot>,
    event: Option<OpenStopEvent>,
    generation: u64,
    running: bool,
    /// System sleep owns the radio: administrative events are recorded
    /// (latest wins) but no worker runs until `system_resume`.
    sleeping: bool,
    /// IFF_UP at `system_park` time; resume restores it with a fresh
    /// init unless a later administrative event superseded it.
    was_open: bool,
}
impl Admin {
    pub(super) const fn new() -> Self {
        Self {
            binding: None,
            event: None,
            generation: 0,
            running: false,
            sleeping: false,
            was_open: false,
        }
    }
}
struct Target<C: ControlIo, B: PacketIo, E: Environment>(TcbWeak<Device<C, B, E>>);
impl<C: ControlIo, B: PacketIo, E: Environment> core::fmt::Debug for Target<C, B, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtl8188euAdminTarget")
            .finish_non_exhaustive()
    }
}
impl<C: ControlIo + 'static, B: PacketIo + 'static, E: Environment + 'static> OpenStopTarget
    for Target<C, B, E>
{
    fn transition(&self, event: OpenStopEvent) {
        let Some(device) = self.0.upgrade() else {
            return;
        };
        if event.name() != device.name || event.up() && !event.current() {
            return;
        }
        device.request_admin(event);
    }
}
impl<C: ControlIo, B: PacketIo, E: Environment> Device<C, B, E> {
    pub(in crate::rtl8xxxu) fn admin_pending(&self) -> bool {
        self.admin.lock().running
    }
    pub(super) fn publish_carrier(&self, up: bool) -> bool {
        let binding = self.admin.lock().binding.clone();
        match binding {
            Some(binding) if up => {
                crate::platform::net::iface::set_link_metadata_for(&binding, true, None, None)
            }
            Some(binding) => crate::platform::net::iface::withdraw_link_metadata_for(&binding),
            None => crate::platform::net::iface::set_link_metadata(&self.name, up, None, None),
        }
    }
    pub(super) fn administratively_open(&self) -> bool {
        let admin = self.admin.lock();
        admin.binding.is_none()
            || !admin.running && admin.event.as_ref().is_some_and(|e| e.up() && e.current())
    }
    /// Synchronous block_on callers cannot wait for a separate PM task.
    /// A bound control operation either owns free state now or rejects Busy.
    pub(super) async fn control_state(
        &self,
        allow_closed: bool,
    ) -> Result<crate::platform::lib::mutex::MutexGuard<'_, State<C, B, E>>, WirelessError> {
        let (bound, running) = {
            let admin = self.admin.lock();
            (admin.binding.is_some(), admin.running)
        };
        if running {
            return Err(WirelessError::Busy);
        }
        let state = if bound {
            self.state.try_lock().ok_or(WirelessError::Busy)?
        } else {
            self.state.lock().await
        };
        if !allow_closed
            && (self.closed.load(Ordering::Acquire) || self.failed.load(Ordering::Acquire))
        {
            return Err(WirelessError::HardwareError);
        }
        Ok(state)
    }
}
impl<C: ControlIo + 'static, B: PacketIo + 'static, E: Environment + 'static> Device<C, B, E> {
    pub(in crate::rtl8xxxu) fn bind_admin(
        self: &TcbArc<Self>,
        registration: NetIfaceSnapshot,
    ) -> Result<(), service_runtime::Error> {
        if registration.name != self.name || registration.mac != self.mac || registration.link_up {
            return Err(service_runtime::Error::State);
        }
        let state = self.state.try_lock().ok_or(service_runtime::Error::State)?;
        if state.service.phase() != service_runtime::Phase::Parked {
            return Err(service_runtime::Error::State);
        }
        state.service.current()?;
        drop(state);
        let mut admin = self.admin.lock();
        if admin.binding.is_some() {
            return Err(service_runtime::Error::State);
        }
        admin.binding = Some(registration.clone());
        drop(admin);
        if !crate::platform::net::iface::set_open_stop_target(
            &registration,
            Arc::new(Target(TcbArc::downgrade(self))),
        ) {
            self.close();
            return Err(service_runtime::Error::State);
        }
        self.publish_carrier(false);
        Ok(())
    }
    fn request_admin(self: &TcbArc<Self>, event: OpenStopEvent) {
        let binding = if event.up() {
            // This observation is only for publication. The captured Device,
            // its original USB claim and current native grants select hardware.
            let Some(binding) = crate::platform::net::iface::lookup(event.name()) else {
                return;
            };
            if !event.current() {
                return;
            }
            Some(binding)
        } else {
            None
        };
        let spawn = {
            let mut admin = self.admin.lock();
            let current = event.current();
            if !current && (event.up() || admin.event.as_ref().is_some_and(OpenStopEvent::current))
            {
                return;
            }
            let Some(next) = admin.generation.checked_add(1) else {
                drop(admin);
                self.close();
                return;
            };
            admin.generation = next;
            if let Some(binding) = binding {
                admin.binding = Some(binding);
            }
            // Serialize immediate admission closure with the worker's final
            // reopen. Registry callbacks run outside its locks, and these
            // short metadata operations perform no await or USB access.
            self.closed.store(true, Ordering::Release);
            self.bssid.store(0, Ordering::Release);
            self.up.store(false, Ordering::Release);
            *self.rx.lock() = None;
            if let Some(binding) = &admin.binding {
                crate::platform::net::iface::withdraw_link_metadata_for(binding);
            }
            admin.event = Some(event);
            // While system sleep owns the radio the event is only
            // recorded; `system_resume` applies the latest one.
            let spawn = !admin.running && !admin.sleeping;
            admin.running = admin.running || spawn;
            spawn
        };
        if spawn {
            let device = self.clone();
            // Boxed: constructing the run_admin future by value in
            // this sync callback was a 60 KiB stack frame
            // (frame-budget gate, ci 50418063293).
            crate::platform::scheduler::spawn(alloc::boxed::Box::pin(async move {
                device.run_admin().await;
            }));
        }
    }
    /// `rtl.ko`: the `IFF_UP` a module never receives (the netif bridge owns
    /// its netdev), run once at publication: `run_admin`'s UP branch.
    #[cfg(feature = "module")]
    pub(in crate::rtl8xxxu) async fn module_open(self: TcbArc<Self>) {
        let mut state = self.state.lock().await;
        state.clear_transmit();
        let result = match state.service.park().await {
            Ok(()) => state.service.resume_parked().await,
            Err(error) => Err(error),
        };
        if result.is_err() {
            state.clear_transmit();
            drop(state);
            self.close();
            return;
        }
        if !self.failed.load(Ordering::Acquire) {
            state.epoch = 0;
            self.closed.store(false, Ordering::Release);
        }
    }
    /// System-sleep prepare: the administrative DOWN park (disconnect,
    /// cache/nonce/PTK cleared by `Service::park`, radio power-off),
    /// whatever the target — rtl8xxxu has no WoWLAN to arm (Linux
    /// `rtl8xxxu_driver` has no `.suspend`; the USB core forced-unbinds
    /// it, and this park is that quiesce ahead of re-enumeration).
    /// A terminal device has nothing live to park. `Busy` while an
    /// administrative transition runs: the coordinator aborts and the
    /// device stays usable.
    pub(in crate::rtl8xxxu) async fn system_park(self: &TcbArc<Self>) -> Result<(), WirelessError> {
        {
            let mut admin = self.admin.lock();
            if admin.sleeping {
                return Ok(());
            }
            if admin.running {
                return Err(WirelessError::Busy);
            }
            admin.was_open = admin.binding.is_none()
                || admin
                    .event
                    .as_ref()
                    .is_some_and(|event| event.up() && event.current());
            admin.sleeping = true;
        }
        if self.failed.load(Ordering::Acquire) {
            return Ok(());
        }
        self.closed.store(true, Ordering::Release);
        self.bssid.store(0, Ordering::Release);
        self.up.store(false, Ordering::Release);
        *self.rx.lock() = None;
        self.publish_carrier(false);
        let mut state = self.state.lock().await;
        state.clear_transmit();
        let result = state.service.park().await;
        if result.is_err() {
            state.clear_transmit();
            drop(state);
            self.close();
            self.admin.lock().sleeping = false;
            return Err(WirelessError::HardwareError);
        }
        Ok(())
    }
    /// Paired resume: a fresh init (`park` + `resume_parked`, the IFF_UP
    /// path) when the interface was open at park time or a later
    /// administrative UP superseded it; otherwise it stays parked DOWN.
    /// No association, key or nonce survives: the station rejoins fresh.
    pub(in crate::rtl8xxxu) async fn system_resume(
        self: &TcbArc<Self>,
    ) -> Result<(), WirelessError> {
        let (generation, want_open) = {
            let admin = self.admin.lock();
            if !admin.sleeping {
                return Ok(());
            }
            let want_open = admin
                .event
                .as_ref()
                .map_or(admin.was_open, |event| event.up() && event.current());
            (admin.generation, want_open)
        };
        let mut result = Ok(());
        if want_open && !self.failed.load(Ordering::Acquire) {
            let mut state = self.state.lock().await;
            state.clear_transmit();
            result = match state.service.park().await {
                Ok(()) => state.service.resume_parked().await,
                Err(error) => Err(error),
            };
            if result.is_ok() && !self.failed.load(Ordering::Acquire) {
                state.epoch = 0;
                self.closed.store(false, Ordering::Release);
            } else {
                state.clear_transmit();
            }
        }
        // An administrative event recorded during the wake is applied by
        // the ordinary worker now that sleep no longer owns the radio.
        let spawn = {
            let mut admin = self.admin.lock();
            admin.sleeping = false;
            let spawn = admin.generation != generation && !admin.running;
            admin.running = admin.running || spawn;
            spawn
        };
        if result.is_err() {
            self.close();
        }
        if spawn {
            let device = self.clone();
            // Boxed: constructing the run_admin future by value in
            // this sync callback was a 60 KiB stack frame
            // (frame-budget gate, ci 50418063293).
            crate::platform::scheduler::spawn(alloc::boxed::Box::pin(async move {
                device.run_admin().await;
            }));
        }
        result.map_err(|_| WirelessError::HardwareError)
    }
    async fn run_admin(self: TcbArc<Self>) {
        loop {
            let (generation, event) = {
                let admin = self.admin.lock();
                (admin.generation, admin.event.clone())
            };
            let Some(event) = event else {
                self.close();
                return;
            };
            let mut state = self.state.lock().await;
            state.clear_transmit();
            // Heap-built sub-futures: holding the park/resume_parked
            // state machines by value made this closure a 30008-byte
            // frame (frame-budget gate, ci 50422896967), and a direct
            // `Box::pin(..)` here still reserves the child future's
            // slot in this frame (29992 bytes, ci 50449116849).
            // `future_heap::build` constructs in an inline-never frame
            // and retains the future on the heap.
            let result = if event.up() && event.current() {
                // Every real UP follows initial DOWN or another real DOWN.
                // Even a coalesced reversal must retire the old association;
                // an unfinished earlier wake may have left RX-only state.
                match crate::future_heap::build(|| state.service.park()).await {
                    Ok(()) => crate::future_heap::build(|| state.service.resume_parked()).await,
                    Err(error) => Err(error),
                }
            } else {
                crate::future_heap::build(|| state.service.park()).await
            };
            if result.is_err() {
                state.clear_transmit();
                drop(state);
                self.close();
                self.admin.lock().running = false;
                return;
            }
            let (current, same) = {
                let admin = self.admin.lock();
                let current = event.current();
                let same = admin.generation == generation;
                if event.up() && same && current && !self.failed.load(Ordering::Acquire) {
                    state.epoch = 0;
                    self.closed.store(false, Ordering::Release);
                }
                (current, same)
            };
            if event.up() && !current && same {
                // Registration loss during an actual wake cannot publish to a
                // successor. Finish this old device's park under its own grant.
                let _ = crate::future_heap::build(|| state.service.park()).await;
                drop(state);
                self.close();
                self.admin.lock().running = false;
                return;
            }
            drop(state);
            let mut admin = self.admin.lock();
            if admin.generation == generation {
                admin.running = false;
                return;
            }
            // A reversal never drops the completed/pending native operation.
            // Apply the latest original-receiver request in the next iteration.
        }
    }
}
