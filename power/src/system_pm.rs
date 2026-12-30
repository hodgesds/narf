// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Async pre/post hooks for system suspend.
//!
//! [`crate::device_pm`] deliberately runs synchronously with interrupts
//! gated, which is the right environment for PCI configuration save/restore
//! but cannot carry an interrupt-driven firmware exchange.  This registry is
//! the preceding/following phase: prepare hooks run while the scheduler and
//! device interrupts still service futures; resume hooks run only after the
//! synchronous device fan-out has restored them.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;

use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};

use crate::device_pm::DevicePmError;
use narf_lib::tcb_arena::TcbArc;

/// Object-safe future returned by an asynchronous system-PM driver hook.
pub type SystemPmFuture<'a> = Pin<Box<dyn Future<Output = Result<(), DevicePmError>> + Send + 'a>>;

/// Actual system transition requested by the coordinator. Firmware _DSW
/// uses S0 for suspend-to-idle, S3 for suspend-to-RAM and S4 for
/// hibernation; a driver must not guess the target from callback ordering or
/// a register observation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SystemSleepState {
    S0Idle,
    S3,
    /// Hibernation. Preparation is Linux's `freeze`: the device is quiesced
    /// and whatever must outlive power loss is moved into system memory,
    /// which the image captures. Nothing runs between the snapshot and power
    /// off, so the device stays frozen while the image is written (Linux's
    /// `thaw` and `poweroff` for a normal hibernation). The paired resume is
    /// `restore` in the resumed image, or `thaw` after a failed snapshot or
    /// image write: either way the device may have lost power and must be
    /// rebuilt from what preparation saved. No coordinator enters S4 yet.
    S4,
    /// Soft power-off (`ACPI_STATE_S5`): the target of a wake route that
    /// stays armed through [`crate::system::power_off`]
    /// (`crate::pci_wake::PciWake::keep_armed_through_poweroff`). Power is
    /// lost as in S4, but nothing is resumed: the next boot starts fresh.
    /// No coordinator prepares asynchronous system PM for it (Linux's
    /// `kernel_power_off` runs `device_shutdown`, not the sleep callbacks).
    S5,
}

impl SystemSleepState {
    /// Whether a wireless driver may arm Wake-on-WLAN for this target.
    /// Linux arms WoWLAN on the suspend path (s2idle/S3, cfg80211
    /// `wiphy_suspend`); hibernation's freeze quiesces the device cold
    /// and never arms it, and soft power-off is not a sleep target a
    /// coordinator prepares. Drivers with a WoW branch must refuse it
    /// when this is false and take their cold suspend instead.
    pub fn wowlan_allowed(self) -> bool {
        matches!(self, Self::S0Idle | Self::S3)
    }
}

/// A driver phase that must run outside the interrupt-gated
/// [`crate::device_pm::DevicePmOps`] fan-out.
///
/// Registration order follows [`crate::device_pm`]: parents register before
/// children.  Preparation runs in reverse order and resume runs forward.
/// A failing `prepare` must leave its own device usable; the coordinator
/// resumes every earlier successful hook before returning to the caller.
pub trait AsyncSystemPm: Send + Sync {
    /// The protection domain of the driver's state, which the core enters
    /// around every callback ([`DomainId::FRAME`]: none). Asked once, when
    /// the callbacks are registered.
    fn domain(&self) -> DomainId {
        DomainId::FRAME
    }
    /// Complete asynchronous protocol/firmware work before synchronous
    /// device quiesce gates the corresponding interrupt sources.
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a>;
    /// Target-aware preparation for device wake owners. Existing drivers
    /// inherit their normal preparation when they need no target-specific
    /// firmware or routing work.
    fn prepare_suspend_target<'a>(&'a self, _target: SystemSleepState) -> SystemPmFuture<'a> {
        self.prepare_suspend()
    }
    /// Undo [`Self::prepare_suspend`] after synchronous device resume has
    /// restored the transport and its interrupt sources.
    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a>;
}

#[derive(Clone)]
struct Entry {
    name: TcbString,
    ops: TcbArc<dyn AsyncSystemPm>,
    domain: DomainId,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncSystemPmEntry")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

static REGISTRY: IrqSafeSpinLock<TcbVec<Entry>> = IrqSafeSpinLock::new(TcbVec::new());

/// Register or replace a named asynchronous system-PM hook.  Replacing by
/// name makes driver re-probe idempotent without perturbing parent/child
/// ordering. The coordinator clones and drops `ops` under its own rights, so
/// a driver that registers from its own domain builds it with
/// `narf_lib::sync::shared_arc`.
pub fn register_async_system_pm(name: &str, ops: TcbArc<dyn AsyncSystemPm>) {
    narf_memory::debug_assert_shared(&*ops);
    let entry = Entry {
        name: TcbString::copy_from_str(name),
        domain: ops.domain(),
        ops,
    };
    let _replaced = {
        let mut registry = REGISTRY.lock();
        match registry.iter_mut().find(|slot| slot.name.as_str() == name) {
            Some(slot) => Some(core::mem::replace(slot, entry)),
            None => {
                registry.push(entry);
                None
            }
        }
    };
}

/// Withdraw a device before its owner/module context is retired.
pub fn unregister_async_system_pm(name: &str) {
    REGISTRY.lock().retain(|entry| entry.name.as_str() != name);
}

/// Number of registered asynchronous system-PM hooks.
pub fn async_system_pm_count() -> usize {
    REGISTRY.lock().len()
}

/// A failed prepare hook, retained for diagnostics after the successful
/// preceding hooks have been unwound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsyncPrepareFailure {
    pub name: String,
    pub error: DevicePmError,
}

/// The successfully prepared portion of a system-PM transition.  It is kept
/// by the suspend coordinator across the synchronous platform phase so its
/// exact paired resume order cannot be confused with a later registration.
#[derive(Debug)]
pub struct AsyncSystemPmTransition {
    // Stored in the order preparation ran: leaf → root.  Resume reverses it
    // to restore root → leaf.
    prepared: TcbVec<Entry>,
    failure: Option<AsyncPrepareFailure>,
}

impl AsyncSystemPmTransition {
    /// Whether every registered asynchronous prepare hook completed.
    pub fn succeeded(&self) -> bool {
        self.failure.is_none()
    }

    /// The first failed prepare, if any.
    pub fn failure(&self) -> Option<&AsyncPrepareFailure> {
        self.failure.as_ref()
    }

    /// Resume exactly the hooks whose prepare completed.  It is best-effort:
    /// all hooks receive their paired resume even if an earlier one fails.
    pub async fn resume(&self) -> Vec<AsyncPrepareFailure> {
        let mut failures = Vec::new();
        for entry in self.prepared.iter().rev() {
            let resumed =
                crate::callback::future(entry.domain, || entry.ops.resume_from_suspend()).await;
            if let Err(error) = resumed {
                crate::device_pm::pm_dev_err(entry.name.as_str(), "resume", "", error);
                failures.push(AsyncPrepareFailure {
                    name: String::from(entry.name.as_str()),
                    error,
                });
            }
        }
        failures
    }
}

/// Run asynchronous system-PM preparation in reverse registration order.
/// The registry lock is released before every await.  Call
/// [`AsyncSystemPmTransition::resume`] even when this returns a failed
/// transition so all earlier hooks are rolled back.
pub async fn prepare_async_system_pm() -> AsyncSystemPmTransition {
    prepare_async_system_pm_for(SystemSleepState::S3).await
}

/// Run preparation for the coordinator's actual target, retaining the same
/// ordering, cancellation and rollback contract as the legacy S3 entry.
pub async fn prepare_async_system_pm_for(target: SystemSleepState) -> AsyncSystemPmTransition {
    let snapshot: Vec<Entry> = REGISTRY.lock().iter().cloned().collect();
    prepare_entries(snapshot, target).await
}

async fn prepare_entries(
    snapshot: Vec<Entry>,
    target: SystemSleepState,
) -> AsyncSystemPmTransition {
    let mut prepared = TcbVec::new();
    prepared.reserve(snapshot.len());
    for entry in snapshot.iter().rev() {
        let prepare =
            crate::callback::future(entry.domain, || entry.ops.prepare_suspend_target(target));
        match prepare.await {
            Ok(()) => prepared.push(entry.clone()),
            Err(error) => {
                return AsyncSystemPmTransition {
                    prepared,
                    failure: Some(AsyncPrepareFailure {
                        name: String::from(entry.name.as_str()),
                        error,
                    }),
                };
            }
        }
    }
    AsyncSystemPmTransition {
        prepared,
        failure: None,
    }
}

/// Test-only registry reset.
#[doc(hidden)]
pub fn __reset_for_test() {
    REGISTRY.lock().clear();
}

/// Scoped async-hook registry isolation; queued scheduler work is untouched.
#[cfg(feature = "wake-test")]
#[derive(Debug)]
pub struct TestRegistry(TcbVec<Entry>);

/// # Safety
/// Serialize registry registration/preparation against this scope and drive
/// all test-created transitions terminal before the guard restores real hooks.
#[cfg(feature = "wake-test")]
pub unsafe fn __test_registry_scope() -> TestRegistry {
    TestRegistry(core::mem::take(&mut *REGISTRY.lock()))
}

#[cfg(feature = "wake-test")]
impl Drop for TestRegistry {
    fn drop(&mut self) {
        core::mem::swap(&mut *REGISTRY.lock(), &mut self.0);
    }
}

#[cfg(feature = "wake-test")]
#[path = "system_pm_tests.rs"]
mod tests;
