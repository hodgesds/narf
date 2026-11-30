//! B0 interrupt ops — Linux `hw_atl_b0.c`: `hw_atl_b0_hw_irq_enable`,
//! `_hw_irq_disable`, `_hw_irq_read`, `_hw_interrupt_moderation_set`.
//!
//! Owner in wave 1: lane data (interrupt moderation / ITR).

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult};
use crate::hw_atl::llh;

/// `hw_atl_b0_hw_irq_enable`: `hw_atl_itr_irq_msk_setlsw_set(LODWORD(mask))`.
pub fn hw_atl_b0_hw_irq_enable(hw: &mut AqHw, mask: u64) -> AqResult {
    llh::itr_irq_msk_setlsw_set(hw, mask as u32);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_irq_disable`: mask clear + status clear, `dpc++`.
pub fn hw_atl_b0_hw_irq_disable(hw: &mut AqHw, mask: u64) -> AqResult {
    llh::itr_irq_msk_clearlsw_set(hw, mask as u32);
    llh::itr_irq_status_clearlsw_set(hw, mask as u32);
    hw.dpc.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_irq_read`: `hw_atl_itr_irq_statuslsw_get`.
pub fn hw_atl_b0_hw_irq_read(hw: &mut AqHw) -> AqResult<u64> {
    let mask = u64::from(llh::itr_irq_statuslsw_get(hw));
    hw.err_from_flags().map(|()| mask)
}

/// `hw_atl_b0_hw_interrupt_moderation_set`.
// PORT(data): itr mode (AQ_CFG_INTERRUPT_MODERATION_{ON,AUTO,OFF}),
// hw_atl_tdm_tx_desc_wr_wb_irq_en_set / hw_atl_rdm_rx_desc_wr_wb_irq_en_set,
// hw_atl_itr_irq_auto_moderation / per-queue itr_tx/itr_rx timers from the
// link speed table. Until ported the reset-default (moderation off) stays.
pub fn hw_atl_b0_hw_interrupt_moderation_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}
