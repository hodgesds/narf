// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Frequency QoS: Linux `kernel/power/qos.c` `struct freq_constraints`,
//! the store behind a device's `DEV_PM_QOS_MIN_FREQUENCY` and
//! `DEV_PM_QOS_MAX_FREQUENCY` (`drivers/base/power/qos.c`).
//!
//! Values are kHz (`s32`). The effective minimum is the largest minimum
//! request (0 with none, `FREQ_QOS_MIN_DEFAULT_VALUE`); the effective
//! maximum is the smallest maximum request (`S32_MAX` with none,
//! `FREQ_QOS_MAX_DEFAULT_VALUE`). A request of `PM_QOS_DEFAULT_VALUE`
//! (-1) stands for the default; any other negative value is `-EINVAL`
//! (`freq_qos_value_invalid`). Adding, updating or dropping a request
//! that moves the effective value runs that type's notifiers with the
//! new value (`pm_qos_update_target`), with no lock held.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// `PM_QOS_DEFAULT_VALUE`: "use the default".
pub const PM_QOS_DEFAULT_VALUE: i32 = -1;
/// `FREQ_QOS_MIN_DEFAULT_VALUE` / `PM_QOS_MIN_FREQUENCY_DEFAULT_VALUE`.
pub const FREQ_QOS_MIN_DEFAULT_VALUE: i32 = 0;
/// `FREQ_QOS_MAX_DEFAULT_VALUE` / `PM_QOS_MAX_FREQUENCY_DEFAULT_VALUE`.
pub const FREQ_QOS_MAX_DEFAULT_VALUE: i32 = i32::MAX;

/// `enum freq_qos_req_type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FreqQosType {
    /// `FREQ_QOS_MIN`: a floor.
    Min,
    /// `FREQ_QOS_MAX`: a ceiling.
    Max,
}

impl FreqQosType {
    const fn default_value(self) -> i32 {
        match self {
            FreqQosType::Min => FREQ_QOS_MIN_DEFAULT_VALUE,
            FreqQosType::Max => FREQ_QOS_MAX_DEFAULT_VALUE,
        }
    }
}

/// A notifier: called with the new effective value.
pub type FreqQosNotifier = Arc<dyn Fn(i32) + Send + Sync>;

#[derive(Default)]
struct Inner {
    /// `(request id, value)`.
    min: TcbVec<(u64, i32)>,
    max: TcbVec<(u64, i32)>,
}

impl Inner {
    fn list(&mut self, ty: FreqQosType) -> &mut TcbVec<(u64, i32)> {
        match ty {
            FreqQosType::Min => &mut self.min,
            FreqQosType::Max => &mut self.max,
        }
    }

    /// `pm_qos_get_value`: `PM_QOS_MAX` aggregation for the floor,
    /// `PM_QOS_MIN` for the ceiling, the default when there is no request.
    fn value(&self, ty: FreqQosType) -> i32 {
        match ty {
            FreqQosType::Min => self.min.iter().map(|r| r.1).max(),
            FreqQosType::Max => self.max.iter().map(|r| r.1).min(),
        }
        .unwrap_or(ty.default_value())
    }
}

enum Action {
    Add,
    Update,
    Remove,
}

/// `struct freq_constraints`: one device's frequency floor and ceiling
/// requests.
pub struct FreqQos {
    inner: IrqSafeSpinLock<Inner>,
    notifiers: IrqSafeSpinLock<TcbVec<(u64, FreqQosType, FreqQosNotifier)>>,
    next_id: AtomicU64,
}

impl core::fmt::Debug for FreqQos {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FreqQos")
            .field("min", &self.read_value(FreqQosType::Min))
            .field("max", &self.read_value(FreqQosType::Max))
            .finish()
    }
}

/// `freq_qos_value_invalid`.
const fn invalid(value: i32) -> bool {
    value < 0 && value != PM_QOS_DEFAULT_VALUE
}

impl FreqQos {
    /// `freq_constraints_init`: no requests, no notifiers.
    pub fn new() -> Arc<Self> {
        Arc::new(FreqQos {
            inner: IrqSafeSpinLock::new(Inner::default()),
            notifiers: IrqSafeSpinLock::new(TcbVec::new()),
            next_id: AtomicU64::new(1),
        })
    }

    /// `freq_qos_read_value`: the effective floor or ceiling, kHz.
    pub fn read_value(&self, ty: FreqQosType) -> i32 {
        self.inner.lock().value(ty)
    }

    /// `pm_qos_update_target` for the `ty` list: whether the effective
    /// value moved (the notifiers ran).
    fn apply(&self, ty: FreqQosType, id: u64, action: Action, value: i32) -> bool {
        let new_value = if value == PM_QOS_DEFAULT_VALUE {
            ty.default_value()
        } else {
            value
        };
        let (prev, curr) = {
            let mut g = self.inner.lock();
            let prev = g.value(ty);
            let list = g.list(ty);
            list.retain(|r| r.0 != id);
            if !matches!(action, Action::Remove) {
                list.push((id, new_value));
            }
            (prev, g.value(ty))
        };
        if prev == curr {
            return false;
        }
        let run: alloc::vec::Vec<FreqQosNotifier> = self
            .notifiers
            .lock()
            .iter()
            .filter(|n| n.1 == ty)
            .map(|n| n.2.clone())
            .collect();
        for f in run {
            f(curr);
        }
        true
    }

    /// `freq_qos_add_request(qos, req, type, value)`: the request lives
    /// until the returned handle is dropped (`freq_qos_remove_request`).
    pub fn add_request(
        self: &Arc<Self>,
        ty: FreqQosType,
        value: i32,
    ) -> Result<FreqQosRequest, FsError> {
        if invalid(value) {
            return Err(FsError::InvalidData);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.apply(ty, id, Action::Add, value);
        Ok(FreqQosRequest {
            qos: self.clone(),
            ty,
            id,
        })
    }

    /// `freq_qos_add_notifier`: `f` runs whenever the effective `ty` value
    /// changes. Returns the id [`Self::remove_notifier`] takes.
    pub fn add_notifier(&self, ty: FreqQosType, f: FreqQosNotifier) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.notifiers.lock().push((id, ty, f));
        id
    }

    /// `freq_qos_remove_notifier`.
    pub fn remove_notifier(&self, id: u64) -> bool {
        let mut g = self.notifiers.lock();
        let before = g.len();
        g.retain(|n| n.0 != id);
        g.len() != before
    }
}

/// `struct freq_qos_request`: one floor or ceiling request, dropped
/// (`freq_qos_remove_request`) with the handle.
pub struct FreqQosRequest {
    qos: Arc<FreqQos>,
    ty: FreqQosType,
    id: u64,
}

impl core::fmt::Debug for FreqQosRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FreqQosRequest")
            .field("ty", &self.ty)
            .field("value", &self.value())
            .finish()
    }
}

impl FreqQosRequest {
    /// The request's type.
    pub fn kind(&self) -> FreqQosType {
        self.ty
    }

    /// The value it requests (`pnode.prio`), the default in place of -1.
    pub fn value(&self) -> i32 {
        let mut g = self.qos.inner.lock();
        let ty = self.ty;
        g.list(ty)
            .iter()
            .find(|r| r.0 == self.id)
            .map_or(ty.default_value(), |r| r.1)
    }

    /// `freq_qos_update_request`: `Ok(true)` when the effective value
    /// moved, `Ok(false)` when it did not (or the request already held
    /// `value`), `-EINVAL` for an invalid value.
    pub fn update(&self, value: i32) -> Result<bool, FsError> {
        if invalid(value) {
            return Err(FsError::InvalidData);
        }
        if self.value() == value {
            return Ok(false);
        }
        Ok(self.qos.apply(self.ty, self.id, Action::Update, value))
    }
}

impl FreqQosRequest {
    /// `dev_pm_qos_update_request` on a frequency request: unlike
    /// [`Self::update`] there is no range check (`apply_constraint` goes
    /// straight to `freq_qos_apply`), so a negative value other than -1 is
    /// stored as is. Whether the effective value moved.
    pub fn update_dev_pm_qos(&self, value: i32) -> bool {
        if self.value() == value {
            return false;
        }
        self.qos.apply(self.ty, self.id, Action::Update, value)
    }
}

impl Drop for FreqQosRequest {
    fn drop(&mut self) {
        self.qos
            .apply(self.ty, self.id, Action::Remove, PM_QOS_DEFAULT_VALUE);
    }
}
