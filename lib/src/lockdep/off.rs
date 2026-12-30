// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The checker in a build that does not check: nothing.

use core::fmt;
use core::marker::PhantomData;
use core::panic::Location;

/// Whether this build checks the order of locks.
pub const CHECKED: bool = false;

/// Nothing is found.
#[derive(Clone, Copy, Debug)]
pub enum Report {}

impl fmt::Display for Report {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {}
    }
}

/// See the checked build's.
#[derive(Debug)]
pub struct LockMap;

impl LockMap {
    // No `Default`: the place of the call is what counts.
    #[allow(clippy::new_without_default)]
    #[inline(always)]
    pub const fn new() -> Self {
        Self
    }

    #[inline(always)]
    pub const fn same_class(&self) -> Self {
        Self
    }
}

/// See the checked build's.
#[derive(Debug)]
pub struct SleepingStack;

impl SleepingStack {
    #[allow(clippy::new_without_default)]
    #[inline(always)]
    pub const fn new() -> Self {
        Self
    }
}

// A lock is no larger for what a checked build keeps in it.
const _: () = assert!(size_of::<LockMap>() == 0 && size_of::<HeldSleeping<'static>>() == 0);

#[inline(always)]
pub fn before(_: &LockMap, _: u8) {}

#[inline(always)]
pub fn acquire(_: &LockMap, _: u8) {}

#[inline(always)]
pub fn acquire_in_set(_: &LockMap, _: &'static Location<'static>) {}

#[inline(always)]
pub fn taken(_: &LockMap, _: u8, _: bool) {}

#[inline(always)]
pub fn release(_: &LockMap, _: bool) {}

#[inline(always)]
pub fn holds(_: &LockMap) -> bool {
    false
}

#[inline(always)]
pub fn chained(_: &LockMap) -> u8 {
    0
}

#[inline(always)]
pub fn chained_sleeping(_: &SleepingStack, _: &LockMap) -> u8 {
    0
}

#[inline(always)]
pub fn any_sleeping(_: &SleepingStack) -> bool {
    false
}

#[inline(always)]
pub fn before_sleeping(_: &SleepingStack, _: &LockMap, _: u8) {}

/// See the checked build's.
#[derive(Debug)]
pub struct HeldSleeping<'a>(PhantomData<(*const (), &'a LockMap)>);

/// # Safety
///
/// See the checked build's.
#[inline(always)]
pub unsafe fn taken_sleeping<'a>(
    _: &SleepingStack,
    _: &'a LockMap,
    _: u8,
    _: bool,
) -> HeldSleeping<'a> {
    HeldSleeping(PhantomData)
}

#[inline(always)]
pub fn irqs_on() {}

#[inline(always)]
pub fn pause() {}

#[inline(always)]
pub fn resume() {}

#[inline(always)]
pub fn take_report() -> Option<Report> {
    None
}

#[inline(always)]
pub fn set_report_hook(_: fn(&Report)) {}
