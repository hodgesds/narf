//! `aq_drvinfo.c` with `CONFIG_HWMON=n` (its `#else` branch): the module
//! build's `crate::drvinfo`. The hwmon registry is not reachable through the
//! KABI, so no temperature sensor is published.

use alloc::sync::Arc;

use crate::hw::AqResult;
use crate::nic::AqNic;

/// `aq_drvinfo_init`: `return 0`.
pub fn aq_drvinfo_init(_nic: &Arc<AqNic>) -> AqResult {
    Ok(())
}

/// Nothing was registered.
pub fn aq_drvinfo_exit(_nic: &AqNic) {}
