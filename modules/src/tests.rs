// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! No-op host-side test module so `cfg(test)` doesn't fail. All real
//! tests live in `tests_smoke.rs` and are registered through
//! `kernel_test_in!` to land in the `narf.tests` ELF section.
