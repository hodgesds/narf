//! Antigua interrupt moderation — Linux `hw_atl2_hw_interrupt_moderation_set`.
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult};

/// `hw_atl2_hw_interrupt_moderation_set`.
// PORT(data): per-queue itr timers from the link-speed table
// (hw_atl2_hw_interrupt_moderation_set's timers_table_*), wrb irq enables.
pub fn hw_atl2_hw_interrupt_moderation_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}
