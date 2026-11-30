//! Hardware monitoring (MAC / PHY temperature) — Linux
//! `atlantic/aq_drvinfo.c`.
//!
//! Owner in wave 1: lane fw.

#![allow(dead_code)]

use crate::hw::AqResult;
use crate::nic::AqNic;

/// `aq_drvinfo_init(ndev)`: register the hwmon device (`temp1` PHY,
/// `temp2` MAC when the ops exist).
// PORT(fw): needs a NARF hwmon registration surface; until then no
// sensors are published.
pub fn aq_drvinfo_init(_nic: &AqNic) -> AqResult {
    Ok(())
}
