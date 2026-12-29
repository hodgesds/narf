// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ordered map of the cross-domain registries of this crate (#5565): see
//! [`narf_lib::tcb_map`]. Many of them have a row for every socket, address or
//! route that a program makes, and grow with their spinlock held.

pub(crate) use narf_lib::tcb_map::{Entry, TcbMap};
