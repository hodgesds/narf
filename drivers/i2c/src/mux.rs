// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I2C multiplexer framework core model (Linux
//! `drivers/i2c/i2c-mux.c`): the channel-selection state every
//! mux chip driver (pca954x, i2c-mux-gpio, ...) shares, without
//! any chip's register layout.
//!
//! Linux semantics modelled here:
//! - A mux sits on a parent adapter and creates one child
//!   adapter per channel (`i2c_mux_add_adapter`); a transfer on
//!   a child first selects that channel (`mux->select`), runs
//!   on the parent, then deselects (`mux->deselect`) unless the
//!   mux is marked `I2C_MUX_LOCKED` / idle-deselect is off.
//! - With an idle timeout (`idle_timeout` in
//!   `i2c_mux_alloc`), deselection is deferred: the channel
//!   stays selected for back-to-back transfers and is dropped
//!   only once the bus has been idle for the timeout. A
//!   transfer on a different channel reselects immediately.
//! - Nested muxes select parent-first: the outer channel must
//!   be connected before the inner mux is reachable at all, and
//!   deselection unwinds inner-first.
//! - Arbitration (`I2C_MUX_ARB_STOP` class): while a channel
//!   is selected for a transfer, a competing selection is
//!   refused rather than silently switching the bus under the
//!   in-flight transfer.
//!
//! This module is the pure state machine plus the decision
//! functions a chip driver calls; it issues no transfers and
//! registers no adapters yet. Wiring it to the bus registry
//! and a first chip driver is the follow-on slice (#3755).

/// Why a mux operation was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MuxError {
    /// Channel index the mux does not have.
    NoChannel,
    /// A transfer already holds a (different) channel selected.
    Busy,
    /// Deselect/release without a matching selection.
    NotSelected,
}

/// What the chip driver must do to the hardware for a
/// selection request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SelectAction {
    /// Channel already connected: run the transfer directly.
    AlreadySelected,
    /// Program the mux to connect this channel first.
    Program(u32),
}

/// What the chip driver must do after a transfer completes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeselectAction {
    /// Disconnect now (no idle timeout configured).
    ProgramDeselect,
    /// Keep the channel connected until the idle deadline;
    /// `deadline_ms` is when [`MuxState::idle_expired`] starts
    /// answering true.
    DeferUntil(u64),
}

/// One mux's selection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MuxState {
    channels: u32,
    /// Idle-deselect timeout in ms; 0 = deselect immediately
    /// after every transfer (Linux default without
    /// `idle_timeout`).
    idle_timeout_ms: u64,
    /// Currently connected channel, if any.
    selected: Option<u32>,
    /// A transfer is in flight on `selected`.
    in_flight: bool,
    /// When the last transfer completed (idle clock start).
    idle_since_ms: Option<u64>,
}

impl MuxState {
    /// A mux with `channels` child adapters. Zero channels is
    /// a driver bug Linux refuses at `i2c_mux_alloc` time
    /// (`-EINVAL` for `max_adapters` 0 in practice); here it
    /// yields a mux that refuses every selection.
    pub const fn new(channels: u32, idle_timeout_ms: u64) -> Self {
        Self {
            channels,
            idle_timeout_ms,
            selected: None,
            in_flight: false,
            idle_since_ms: None,
        }
    }

    pub fn channels(&self) -> u32 {
        self.channels
    }

    pub fn selected(&self) -> Option<u32> {
        self.selected
    }

    /// Begin a transfer on `channel`: validates the channel,
    /// arbitrates against an in-flight transfer, and says
    /// whether the chip must be programmed. On success the
    /// channel is held until [`Self::end_transfer`].
    pub fn begin_transfer(&mut self, channel: u32) -> Result<SelectAction, MuxError> {
        if channel >= self.channels {
            return Err(MuxError::NoChannel);
        }
        if self.in_flight {
            return Err(MuxError::Busy);
        }
        self.in_flight = true;
        self.idle_since_ms = None;
        if self.selected == Some(channel) {
            Ok(SelectAction::AlreadySelected)
        } else {
            self.selected = Some(channel);
            Ok(SelectAction::Program(channel))
        }
    }

    /// End the in-flight transfer at `now_ms`: immediate
    /// deselect, or defer to the idle deadline. The selection
    /// is kept (but not held) while deferred, so a same-channel
    /// transfer reuses it and a different channel reselects.
    pub fn end_transfer(&mut self, now_ms: u64) -> Result<DeselectAction, MuxError> {
        if !self.in_flight {
            return Err(MuxError::NotSelected);
        }
        self.in_flight = false;
        if self.idle_timeout_ms == 0 {
            self.selected = None;
            self.idle_since_ms = None;
            Ok(DeselectAction::ProgramDeselect)
        } else {
            self.idle_since_ms = Some(now_ms);
            Ok(DeselectAction::DeferUntil(
                now_ms.saturating_add(self.idle_timeout_ms),
            ))
        }
    }

    /// Whether a deferred deselection is due at `now_ms`: the
    /// chip driver polls/timers this and programs the
    /// disconnect, then calls [`Self::note_deselected`]. Never
    /// true while a transfer is in flight.
    pub fn idle_expired(&self, now_ms: u64) -> bool {
        if self.in_flight || self.selected.is_none() {
            return false;
        }
        match self.idle_since_ms {
            Some(since) => now_ms >= since.saturating_add(self.idle_timeout_ms),
            None => false,
        }
    }

    /// Record that the hardware disconnect happened (idle
    /// expiry or teardown).
    pub fn note_deselected(&mut self) {
        self.selected = None;
        self.idle_since_ms = None;
    }
}

/// Selection order for a chain of nested muxes, outermost
/// first: `chain` is `(mux index, channel)` from the root
/// adapter down to the leaf. Linux selects in this order
/// because each inner mux is only reachable through its
/// parent's connected channel.
pub fn select_order(chain: &[(u32, u32)]) -> &[(u32, u32)] {
    chain
}

/// Deselection order for the same chain: exact reverse,
/// innermost first, so no mux is disconnected while a child
/// behind it is still connected. Returns the steps in a fixed
/// buffer plus their count; chains longer than the buffer are
/// truncated from the outermost end (the innermost
/// disconnections, which matter first, are always present).
pub fn deselect_order(chain: &[(u32, u32)]) -> ([(u32, u32); 8], usize) {
    let mut out = [(0, 0); 8];
    let n = chain.len().min(8);
    for (i, step) in chain.iter().rev().take(n).enumerate() {
        out[i] = *step;
    }
    (out, n)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_i2c_mux_selection_state() -> TestResult {
        // Immediate deselect (no idle timeout).
        let mut mux = MuxState::new(4, 0);
        if mux.begin_transfer(4) != Err(MuxError::NoChannel)
            || mux.begin_transfer(2) != Ok(SelectAction::Program(2))
            || mux.begin_transfer(1) != Err(MuxError::Busy)
            || mux.end_transfer(100) != Ok(DeselectAction::ProgramDeselect)
            || mux.selected().is_some()
            || mux.end_transfer(100) != Err(MuxError::NotSelected)
        {
            return TestResult::Fail("i2c-mux immediate-deselect state wrong");
        }
        // Idle timeout: channel stays connected, same-channel
        // reuse, different-channel reselect, expiry boundary.
        let mut mux = MuxState::new(4, 50);
        if mux.begin_transfer(1) != Ok(SelectAction::Program(1))
            || mux.end_transfer(1000) != Ok(DeselectAction::DeferUntil(1050))
            || mux.idle_expired(1049)
            || !mux.idle_expired(1050)
            || mux.begin_transfer(1) != Ok(SelectAction::AlreadySelected)
            || mux.idle_expired(9999)
            || mux.end_transfer(2000) != Ok(DeselectAction::DeferUntil(2050))
            || mux.begin_transfer(3) != Ok(SelectAction::Program(3))
            || mux.end_transfer(2100) != Ok(DeselectAction::DeferUntil(2150))
        {
            return TestResult::Fail("i2c-mux idle-deselect state wrong");
        }
        mux.note_deselected();
        if mux.selected().is_some() || mux.idle_expired(9999) {
            return TestResult::Fail("i2c-mux note_deselected wrong");
        }
        // Nested order: select outer-first, deselect inner-first.
        let chain = [(0, 1), (1, 2), (2, 0)];
        let (steps, n) = deselect_order(&chain);
        if select_order(&chain) != chain || steps[..n] != [(2, 0), (1, 2), (0, 1)] {
            return TestResult::Fail("i2c-mux nested order wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/i2c/mux", smoke_i2c_mux_selection_state);
}
