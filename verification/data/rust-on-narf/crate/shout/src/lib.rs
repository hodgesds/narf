// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A procedural macro: rustc loads this crate as a shared library.

use proc_macro::TokenStream;

/// `shout!(name)` defines `fn name() -> &'static str`, which returns the name
/// in capitals.
#[proc_macro]
pub fn shout(input: TokenStream) -> TokenStream {
    let name = input.to_string();
    format!(
        "fn {name}() -> &'static str {{ {:?} }}",
        name.to_uppercase()
    )
    .parse()
    .expect("a function definition")
}
