// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Atlantic (`hw_atl`: AQC100/107/108/109/111/112 B1 and the D-series A0/B0)
//! register layer, one module per Linux `atlantic/hw_atl/` file.

pub(crate) mod a0_internal;
pub(crate) mod b0_internal;
pub(crate) mod llh;
pub(crate) mod llh_internal;
#[cfg(feature = "builtin")]
mod llh_tests;
pub(crate) mod utils_defs;

// Lane core: the backends (`hw_atl_a0.c`, `hw_atl_b0.c`,
// `hw_atl_utils.c`, `hw_atl_utils_fw2x.c`).
pub(crate) mod a0;
pub(crate) mod b0;
pub(crate) mod fw2x;
pub(crate) mod utils;
