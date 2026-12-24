// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `PERF_TYPE_BREAKPOINT` where no PMU has it: such an event is `ENOENT`, as
//! `perf_init_event` (`kernel/events/core.c`) says for a type that no PMU takes.
//! `perf_breakpoint.rs` is the PMU of x86_64.

use super::PerfEventAttr;
use core::sync::atomic::AtomicU32;

/// There are none.
pub(super) enum Breakpoint {}

impl Breakpoint {
    pub(super) fn inherit(&self, _: u64) {
        match *self {}
    }

    pub(super) fn disinherit(&self, _: u64) {
        match *self {}
    }

    pub(super) fn exec_transfer(&self, _: u64, _: u64) {
        match *self {}
    }

    pub(super) fn modify(&self, _: &PerfEventAttr, _: &PerfEventAttr) -> Result<(), i64> {
        match *self {}
    }

    pub(super) fn starts_enabled(&self) -> bool {
        match *self {}
    }

    pub(super) fn start(&self) {
        match *self {}
    }

    pub(super) fn stop(&self) {
        match *self {}
    }

    pub(super) fn count(&self) -> u64 {
        match *self {}
    }

    pub(super) fn hits_on(&self, _: usize) -> u64 {
        match *self {}
    }

    pub(super) fn take_hits_on(&self, _: usize) -> u64 {
        match *self {}
    }

    pub(super) fn forget_hits(&self) {
        match *self {}
    }

    pub(super) fn limit(&self) -> &AtomicU32 {
        match *self {}
    }

    pub(super) fn sig_data(&self) -> u64 {
        match *self {}
    }

    pub(super) fn set_period(&self, _: u64) {
        match *self {}
    }

    pub(super) fn take_signalled(&self) -> bool {
        match *self {}
    }
}

pub(super) fn settle() {}

pub(super) fn settle_here() {}

pub(super) fn on_cpu_down(_: usize) {}

pub(super) fn on_cpu_up(_: usize) {}

pub(super) fn on_switch(_: u64, _: bool, _: usize) {}

pub(super) fn on_cgroup_switch(_: u64, _: usize) {}
