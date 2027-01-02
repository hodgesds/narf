// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Process-global registry of I2C adapters, keyed by controller name.
//!
//! Each registered bus is an adapter (Linux `struct i2c_adapter`) with a
//! bus number `nr`, the `i2c-<nr>` that names its sysfs device, its
//! `/dev/i2c-<nr>` node and its `/sys/class/i2c-dev/` entry. Numbers are
//! allocated the way `i2c_add_adapter` does for adapters without a static
//! number: the lowest free id from `__i2c_first_dynamic_bus_num`, which is
//! 0 on a platform without I2C board info (`idr_alloc(&i2c_adapter_idr,
//! adap, __i2c_first_dynamic_bus_num, 0)`, drivers/i2c/i2c-core-base.c).
//! A removed adapter keeps its number until its last user is gone, and then
//! frees it for the next one, as `idr_replace` and `idr_remove` do in
//! `i2c_del_adapter`.
//!
//! An [`AdapterUser`] is a reference that [`del_adapter`] waits for
//! (`i2c_get_adapter` / `i2c_put_adapter`, and a client's hold on its parent
//! device). An `Arc` of the adapter or of its bus only keeps the memory.
//!
//! The adapter also carries the two tunables userspace sets through
//! i2c-dev: `retries` (`I2C_RETRIES`) and `timeout` (`I2C_TIMEOUT`), which
//! bound the arbitration-loss retry loop in [`crate::xfer`].

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::Poll;
use narf_lib::id::DomainId;
use narf_lib::sync::{shared_arc, with_shared_alloc, SharedRegistryLock};
use narf_lib::waker_list::WakerSlot;
use narf_scheduler::domain_scope::{finish_release, release_waits};

use crate::{I2cBus, I2cError};

/// `adap->timeout` when the adapter driver sets none: `HZ`, one second
/// (`i2c_register_adapter`: "Set default timeout to 1 second if not
/// already set").
pub const DEFAULT_TIMEOUT_MS: u32 = 1000;

/// One registered adapter: the bus plus the core's per-adapter state.
#[derive(Debug)]
pub struct I2cAdapter {
    nr: u32,
    bus: Arc<dyn I2cBus>,
    /// `adap->retries`: extra attempts after an arbitration loss.
    retries: AtomicU32,
    /// `adap->timeout` in milliseconds: how long the retry loop may run.
    timeout_ms: AtomicU32,
    /// Cleared when the driver no longer runs transfers for the adapter:
    /// open i2c-dev files then see ENODEV.
    live: AtomicBool,
    /// Set under the registry's lock when [`del_adapter`] begins: no user is
    /// added from then on.
    leaving: AtomicBool,
    /// How many [`AdapterUser`]s there are.
    users: AtomicU32,
    /// The [`del_adapter`] that waits for them (`adap->dev_released`).
    unused: WakerSlot,
}

impl I2cAdapter {
    /// The bus number (`adap->nr`, `i2c_adapter_id`).
    pub fn nr(&self) -> u32 {
        self.nr
    }

    /// The controller driver.
    pub fn bus(&self) -> &Arc<dyn I2cBus> {
        &self.bus
    }

    /// `adap->retries`.
    pub fn retries(&self) -> u32 {
        self.retries.load(Ordering::Acquire)
    }

    /// Set `adap->retries` (i2c-dev `I2C_RETRIES`).
    pub fn set_retries(&self, retries: u32) {
        self.retries.store(retries, Ordering::Release);
    }

    /// `adap->timeout`, in milliseconds.
    pub fn timeout_ms(&self) -> u32 {
        self.timeout_ms.load(Ordering::Acquire)
    }

    /// Set `adap->timeout` (i2c-dev `I2C_TIMEOUT`, which passes units of
    /// 10 ms).
    pub fn set_timeout_ms(&self, ms: u32) {
        self.timeout_ms.store(ms, Ordering::Release);
    }

    /// Whether the adapter still runs transfers. It does until
    /// [`del_adapter`] returns.
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    /// Whether [`del_adapter`] has begun.
    pub(crate) fn is_leaving(&self) -> bool {
        self.leaving.load(Ordering::Acquire)
    }

    /// Resolves once the adapter has no user.
    async fn unused(&self) {
        core::future::poll_fn(|cx| {
            self.unused.set(cx.waker());
            if self.users.load(Ordering::SeqCst) == 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// A user of an adapter, for which [`del_adapter`] waits: an open
/// `/dev/i2c-N`, a client, whoever called [`get_adapter`]. Dropping it is
/// `i2c_put_adapter`.
#[derive(Debug)]
pub struct AdapterUser(Arc<I2cAdapter>);

impl AdapterUser {
    /// A user of `adapter`; `None` once [`del_adapter`] has begun.
    pub fn new(adapter: &Arc<I2cAdapter>) -> Option<Self> {
        let _registry = ADAPTERS.lock();
        Self::counted(adapter)
    }

    /// [`Self::new`] with the registry's lock held.
    fn counted(adapter: &Arc<I2cAdapter>) -> Option<Self> {
        if adapter.is_leaving() {
            return None;
        }
        adapter.users.fetch_add(1, Ordering::SeqCst);
        Some(Self(adapter.clone()))
    }
}

impl Deref for AdapterUser {
    type Target = Arc<I2cAdapter>;

    fn deref(&self) -> &Arc<I2cAdapter> {
        &self.0
    }
}

impl Drop for AdapterUser {
    fn drop(&mut self) {
        if self.0.users.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.unused.wake();
        }
    }
}

static ADAPTERS: SharedRegistryLock<Vec<Arc<I2cAdapter>>> = SharedRegistryLock::new(Vec::new());

/// The adapters that [`del_adapter`] took from [`ADAPTERS`] and that still have
/// users. Nobody finds one here; it only keeps its number. Locked with
/// [`ADAPTERS`] held.
static LEAVING: SharedRegistryLock<Vec<Arc<I2cAdapter>>> = SharedRegistryLock::new(Vec::new());

/// Lock-free snapshot of the registered-bus count. Updated whenever
/// `register_unique` adds an entry. status::paint / other diagnostics
/// read this WITHOUT taking the registry lock so a driver mid-probe
/// (holding the registry via register_unique) doesn't block the
/// diagnostic path on `IrqSafeSpinLock`-induced IF=0 spin.
pub static REGISTERED_COUNT: AtomicU32 = AtomicU32::new(0);

/// The lowest bus number that no adapter holds, one that waits for its last
/// user included (`idr_alloc` from 0).
fn free_nr(adapters: &[Arc<I2cAdapter>]) -> u32 {
    let leaving = LEAVING.lock();
    let mut nr = 0;
    while adapters.iter().chain(leaving.iter()).any(|a| a.nr == nr) {
        nr += 1;
    }
    nr
}

fn insert(g: &mut Vec<Arc<I2cAdapter>>, bus: Arc<dyn I2cBus>) -> Arc<I2cAdapter> {
    let adapter = shared_arc(I2cAdapter {
        nr: free_nr(g),
        bus,
        retries: AtomicU32::new(0),
        timeout_ms: AtomicU32::new(DEFAULT_TIMEOUT_MS),
        live: AtomicBool::new(true),
        leaving: AtomicBool::new(false),
        users: AtomicU32::new(0),
        unused: WakerSlot::new(),
    });
    g.push(adapter.clone());
    REGISTERED_COUNT.store(g.len() as u32, Ordering::Release);
    adapter
}

/// The adapter's nodes and its clients. A driver may add an adapter from its
/// own domain (a display that a hotplug brought), and what is made here is
/// used from all of them.
fn publish(adapter: &Arc<I2cAdapter>) {
    with_shared_alloc(|| {
        crate::i2c_dev::attach_adapter(adapter);
        // i2c_register_adapter → i2c_acpi_register_devices.
        crate::acpi::register_devices(adapter);
        // i2c_register_adapter → of_i2c_register_devices.
        crate::of::register_devices(adapter);
    });
}

/// Register a bus. If another bus with the same `name()` is already
/// present, the new one is rejected and the existing one returned —
/// re-running discovery against already-probed hardware is a no-op.
/// A new adapter gets a bus number and its i2c-dev nodes
/// (`i2cdev_attach_adapter`, run from the bus notifier in Linux).
pub fn register_unique(bus: Arc<dyn I2cBus>) -> Arc<dyn I2cBus> {
    // Drivers of every domain keep the bus and call through it.
    narf_memory::debug_assert_shared(&*bus);
    let adapter = {
        let mut g = ADAPTERS.lock();
        let name = bus.name();
        if let Some(existing) = g.iter().find(|a| a.bus.name() == name) {
            return existing.bus.clone();
        }
        insert(&mut g, bus.clone())
    };
    publish(&adapter);
    bus
}

/// `i2c_add_adapter`, returning the adapter record. `None` when a bus
/// with the same name is already registered.
pub fn add_adapter(bus: Arc<dyn I2cBus>) -> Option<Arc<I2cAdapter>> {
    // Drivers of every domain keep the bus and call through it.
    narf_memory::debug_assert_shared(&*bus);
    let adapter = {
        let mut g = ADAPTERS.lock();
        let name = bus.name();
        if g.iter().any(|a| a.bus.name() == name) {
            return None;
        }
        insert(&mut g, bus)
    };
    publish(&adapter);
    Some(adapter)
}

/// `i2c_del_adapter`: drop the adapter, its clients and its i2c-dev nodes,
/// wait until its last [`AdapterUser`] is gone, and free its number. False when
/// it was not registered.
///
/// A caller that may sleep waits, as in Linux: a file that was open goes on
/// working until it is closed, and nobody uses the bus once this has returned.
/// The caller must hold no `AdapterUser` itself. A caller that cannot sleep
/// ([`finish_release`]) goes on at once. Then no new transfer reaches the bus
/// (ENODEV), one that runs keeps the bus's memory, and the number stays taken
/// until the last user is gone.
pub fn del_adapter(adapter: &Arc<I2cAdapter>) -> bool {
    let removed = {
        let mut g = ADAPTERS.lock();
        let Some(i) = g.iter().position(|a| Arc::ptr_eq(a, adapter)) else {
            return false;
        };
        let a = g.remove(i);
        a.leaving.store(true, Ordering::Release);
        LEAVING.lock().push(a.clone());
        REGISTERED_COUNT.store(g.len() as u32, Ordering::Release);
        a
    };
    if !release_waits() {
        removed.live.store(false, Ordering::Release);
    }
    crate::client::remove_clients_of(&removed.bus);
    crate::i2c_dev::detach_adapter(&removed);
    if removed.users.load(Ordering::SeqCst) == 0 {
        forget(&removed);
    } else {
        let _ = finish_release(
            async move {
                removed.unused().await;
                forget(&removed);
            },
            DomainId::FRAME,
        );
    }
    true
}

/// The last user of `adapter` is gone: `idr_remove`.
fn forget(adapter: &Arc<I2cAdapter>) {
    adapter.live.store(false, Ordering::Release);
    let _registry = ADAPTERS.lock();
    LEAVING.lock().retain(|a| !Arc::ptr_eq(a, adapter));
}

/// Snapshot of every registered bus.
pub fn list() -> Vec<Arc<dyn I2cBus>> {
    ADAPTERS.lock().iter().map(|a| a.bus.clone()).collect()
}

/// Snapshot of every registered adapter, in registration order.
pub fn adapters() -> Vec<Arc<I2cAdapter>> {
    ADAPTERS.lock().clone()
}

/// `i2c_get_adapter(nr)`.
pub fn get_adapter(nr: u32) -> Option<AdapterUser> {
    ADAPTERS
        .lock()
        .iter()
        .find(|a| a.nr == nr)
        .and_then(AdapterUser::counted)
}

/// A new client's hold on the adapter of `bus`, its parent device. `None` for
/// a bus that is not registered yet; [`I2cError::BadHardware`] for one whose
/// adapter is being removed.
pub(crate) fn client_user(bus: &Arc<dyn I2cBus>) -> Result<Option<AdapterUser>, I2cError> {
    let g = ADAPTERS.lock();
    if let Some(adapter) = g.iter().find(|a| same_bus(&a.bus, bus)) {
        return Ok(AdapterUser::counted(adapter));
    }
    if LEAVING.lock().iter().any(|a| same_bus(&a.bus, bus)) {
        return Err(I2cError::BadHardware);
    }
    Ok(None)
}

/// Whether `a` and `b` are the same bus object: the data halves of the
/// fat pointers are compared (vtable halves are not identities).
pub(crate) fn same_bus(a: &Arc<dyn I2cBus>, b: &Arc<dyn I2cBus>) -> bool {
    core::ptr::eq(Arc::as_ptr(a) as *const (), Arc::as_ptr(b) as *const ())
}

/// The adapter record of `bus`, compared by object identity.
pub fn adapter_of(bus: &Arc<dyn I2cBus>) -> Option<Arc<I2cAdapter>> {
    ADAPTERS
        .lock()
        .iter()
        .find(|a| same_bus(&a.bus, bus))
        .cloned()
}

/// Look up a bus by its registered name (the ACPI path of the
/// controller, in the AMD FCH case).
pub fn find(name: &str) -> Option<Arc<dyn I2cBus>> {
    ADAPTERS
        .lock()
        .iter()
        .find(|a| a.bus.name() == name)
        .map(|a| a.bus.clone())
}

/// Number of registered buses.
pub fn count() -> usize {
    ADAPTERS.lock().len()
}

/// Unregister every adapter and its i2c-dev nodes; returns them.
fn take_adapters() -> Vec<Arc<I2cAdapter>> {
    let dropped = core::mem::take(&mut *ADAPTERS.lock());
    REGISTERED_COUNT.store(0, Ordering::Release);
    for adapter in &dropped {
        adapter.live.store(false, Ordering::Release);
        crate::i2c_dev::detach_adapter(adapter);
    }
    dropped
}

/// Test-only: drop every registered bus and its i2c-dev nodes. Inside a
/// [`__isolate_for_test`] scope this drops only what the smoke added;
/// outside one it also drops the boot's real adapters for good.
#[doc(hidden)]
pub fn __reset_for_test() {
    let _ = take_adapters();
}

/// Test-only: the adapters and clients [`__isolate_for_test`] set aside.
/// Dropping it removes whatever the smoke registered, then puts them back
/// with their bus numbers, clients and i2c-dev nodes.
#[doc(hidden)]
#[derive(Debug)]
#[must_use = "dropping the guard restores the registry at once"]
pub struct TestIsolation {
    adapters: Vec<Arc<I2cAdapter>>,
    leaving: Vec<Arc<I2cAdapter>>,
    clients: Vec<Arc<crate::client::I2cClient>>,
}

/// Test-only: run a smoke against an empty adapter and client registry.
/// Kernel smokes share their boot with the real adapters (piix4 and the
/// like); the returned guard restores those when it drops, so later
/// tests still find them.
#[doc(hidden)]
pub fn __isolate_for_test() -> TestIsolation {
    let clients = crate::client::__take_for_test();
    let adapters = take_adapters();
    let leaving = {
        let _registry = ADAPTERS.lock();
        core::mem::take(&mut *LEAVING.lock())
    };
    TestIsolation {
        adapters,
        leaving,
        clients,
    }
}

impl Drop for TestIsolation {
    fn drop(&mut self) {
        crate::client::__reset_for_test();
        __reset_for_test();
        crate::client::__restore_for_test(core::mem::take(&mut self.clients));
        let adapters = core::mem::take(&mut self.adapters);
        {
            let mut g = ADAPTERS.lock();
            for adapter in &adapters {
                adapter.live.store(true, Ordering::Release);
            }
            g.extend(adapters.iter().cloned());
            REGISTERED_COUNT.store(g.len() as u32, Ordering::Release);
            // One whose last user went meanwhile has been forgotten.
            self.leaving.retain(|a| a.users.load(Ordering::SeqCst) != 0);
            LEAVING.lock().append(&mut self.leaving);
        }
        // Publishing an adapter also publishes its restored clients.
        for adapter in &adapters {
            crate::i2c_dev::attach_adapter(adapter);
        }
    }
}

/// Test-only: register without the duplicate-name check (used by
/// smokes that want to confirm uniqueness behaviour).
#[doc(hidden)]
pub fn __push_for_test(bus: Arc<dyn I2cBus>) {
    let adapter = insert(&mut ADAPTERS.lock(), bus);
    crate::i2c_dev::attach_adapter(&adapter);
}
