// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PM upcalls use the same module lifetime/domain gate as packet callbacks.
use alloc::{format, vec::Vec};
use narf_lib::sync::IrqSafeSpinLock;
type Callback = extern "C" fn(u64, u32) -> i32;
struct Driver {
    owner: u64,
    token: u64,
    callback: Callback,
}
impl narf_power::driver_pm::DriverPowerOps for Driver {
    fn power_event(&self, event: u32) -> i32 {
        crate::call_in_module_context(self.owner, || {
            if !self.live() {
                return -19;
            }
            (self.callback)(self.token, event)
        })
    }
    fn live(&self) -> bool {
        narf_bus::module_device_live(self.owner, self.token)
    }
}
struct Entry {
    owner: u64,
    token: u64,
    pm: narf_lib::tcb_arena::TcbArc<narf_power::driver_pm::DriverPm>,
}
static DEVICES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Entry>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
pub fn lookup(
    owner: u64,
    token: u64,
) -> Option<narf_lib::tcb_arena::TcbArc<narf_power::driver_pm::DriverPm>> {
    DEVICES
        .lock()
        .iter()
        .find(|e| e.owner == owner && e.token == token)
        .map(|e| e.pm.clone())
}
pub fn register(owner: u64, token: u64, callback: Callback) -> i32 {
    let Some((cap, device)) = narf_bus::driver_match::module_power_device(owner, token) else {
        return -19;
    };
    if DEVICES
        .lock()
        .iter()
        .any(|e| e.owner == owner && e.token == token)
    {
        return -16;
    }
    let pm = narf_power::driver_pm::register(
        &format!("module-{owner}-{token}"),
        cap,
        device,
        narf_lib::tcb_arena::TcbArc::new(Driver {
            owner,
            token,
            callback,
        }),
    );
    DEVICES.lock().push(Entry { owner, token, pm });
    0
}
pub fn retire(owner: u64, token: u64) {
    let entries: Vec<_> = {
        let mut devices = DEVICES.lock();
        let entries = devices
            .iter()
            .filter(|e| e.owner == owner && e.token == token)
            .map(|e| e.pm.clone())
            .collect();
        devices.retain(|e| !(e.owner == owner && e.token == token));
        entries
    };
    for entry in entries {
        narf_power::driver_pm::unregister(&entry);
    }
}
