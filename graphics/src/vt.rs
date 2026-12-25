// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The virtual terminal: what `drivers/tty/vt/` does with the output of a VT, apart
//! from drawing it, which is [`crate::console`]'s.

pub mod escape;
mod escape_tests;
pub mod font;
mod font_tests;
pub mod ucs;
mod ucs_table;
mod ucs_tests;
pub mod unimap;
pub mod vc;
mod vc_tests;
