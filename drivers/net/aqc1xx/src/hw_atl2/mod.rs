// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Atlantic 2 (`hw_atl2`: AQC113 family) register layer, one module per
//! Linux `atlantic/hw_atl2/` file.

pub(crate) mod internal;
pub(crate) mod llh;
pub(crate) mod llh_internal;
pub(crate) mod utils_defs;

// Lane core: the backend (`hw_atl2.c`, `hw_atl2_utils.c`,
// `hw_atl2_utils_fw.c`).
pub(crate) mod fw;
pub(crate) mod hw;
pub(crate) mod utils;
