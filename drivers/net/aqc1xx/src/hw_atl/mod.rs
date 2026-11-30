//! Atlantic (`hw_atl`: AQC100/107/108/109/111/112 B1 and the D-series A0/B0)
//! register layer, one module per Linux `atlantic/hw_atl/` file.

pub(crate) mod a0_internal;
pub(crate) mod b0_internal;
pub(crate) mod llh;
pub(crate) mod llh_internal;
mod llh_tests;
pub(crate) mod utils_defs;
