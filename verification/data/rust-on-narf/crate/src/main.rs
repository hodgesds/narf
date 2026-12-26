// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Prints what each part of the build produced. `run.sh` compares the line.

include!(concat!(env!("OUT_DIR"), "/built_on.rs"));

shout::shout!(greeting);

fn main() {
    // A second thread, so that the program that was built uses more of the
    // kernel than one write.
    let answer = std::thread::spawn(answer::answer)
        .join()
        .expect("the thread returns");
    println!("{} built-on={BUILT_ON} answer={answer}", greeting());
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_macro_made_the_greeting() {
        assert_eq!(super::greeting(), "GREETING");
    }

    #[test]
    fn a_panic_unwinds() {
        assert!(std::panic::catch_unwind(|| panic!("expected")).is_err());
    }
}
