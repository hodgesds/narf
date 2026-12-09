// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#![cfg_attr(not(test), no_main)]
#![cfg_attr(not(test), no_std)]

#[cfg(any(target_arch = "aarch64", test))]
mod aarch64;
#[cfg(any(test, target_os = "uefi"))]
mod host_test_shims;
#[cfg(any(test, target_os = "uefi"))]
mod tpm;
#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
mod x86_64;
