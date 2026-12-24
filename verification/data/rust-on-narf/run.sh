#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

# Compile, run and test `crate/` with cargo and rustc. The same script runs on
# Linux, when the image is built, and on NARF.
#
# Each step prints `RUST-STEP <name>` before it starts and its output when it
# has ended, so a log shows what was running when a guest stopped.
# RUST-ON-NARF-DONE is the last line, and only when every step gave the
# expected result.

export PATH=/opt/rust/bin:/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/root CARGO_HOME=/var/tmp/cargo-home RUST_BACKTRACE=1
export CARGO_NET_OFFLINE=true CARGO_TERM_COLOR=never
unset LD_LIBRARY_PATH
WORK=/var/tmp/hello
OUT=/tmp/step-output
mkdir -p "$OUT"

# What a step printed so far. `panicked at` from a Rust program would look
# like a panic of NARF to the harness, which then stops the guest.
show() {
  sed 's/panicked at/panicked, at/' "$OUT/$1"
}

# What each thread is doing: its name, the system call and the kernel function
# it waits in.
show_threads() {
  for thread in /proc/[0-9]*/task/[0-9]*; do
    comm='?' call='?' wchan='?'
    { read -r comm < "$thread/comm"; } 2> /dev/null || continue
    { read -r call < "$thread/syscall"; } 2> /dev/null
    { read -r wchan < "$thread/wchan"; } 2> /dev/null
    echo "RUST-THREAD ${thread#/proc/} $comm: $call $wchan"
  done
  head -n 5 /proc/meminfo
}

fail() {
  echo "RUST-FAIL $*"
  show_threads
  exit 1
}

# A step that is still running at its limit is reported before `timeout` kills
# it, while its threads can still say what they wait for.
report_at() {
  while [ "$(date +%s)" -lt "$2" ]; do
    sleep 5
  done
  echo "RUST-HANG $1"
  show "$1"
  show_threads
}

# step <name> <seconds> <command...>
step() {
  name=$1 limit=$2
  shift 2
  echo "RUST-STEP $name"
  report_at "$name" $(($(date +%s) + limit)) &
  watch=$!
  timeout -s KILL $((limit + 60)) "$@" > "$OUT/$name" 2>&1
  status=$?
  kill "$watch" 2> /dev/null
  show "$name"
  [ "$status" -eq 0 ] || fail "$name: exit status $status"
}

# expect <name> <line>: the step printed that line.
expect() {
  grep -qxF "$2" "$OUT/$1" || fail "$1: no line '$2'"
}

rm -rf "$WORK" "$CARGO_HOME"
cp -r /crate "$WORK" && cd "$WORK" || fail "copy the crate"

# The limits and their 60 seconds add up to 4100 seconds. The harness's limit
# has to be longer.
step rustc-version 300 rustc -vV
step cargo-version 120 cargo -V

# One rustc and one linker, without cargo.
echo 'fn main() { println!("one file"); }' > /tmp/one.rs
step rustc-one-file 400 rustc -o /tmp/one /tmp/one.rs
step run-one-file 60 /tmp/one
expect run-one-file "one file"

# Several rustc processes at once, a build script and a procedural macro.
step cargo-build 800 cargo build
greeting="GREETING built-on=$(cat /proc/sys/kernel/ostype) answer=1140"
step run-debug 60 target/debug/hello
expect run-debug "$greeting"

# A second build finds nothing to do: the times and the locks in target/ are
# as cargo left them.
step cargo-build-again 120 cargo build -v
expect cargo-build-again "       Fresh hello v0.1.0 ($WORK)"

# The optimizer's threads.
step cargo-build-release 600 cargo build --release
step run-release 60 target/release/hello
expect run-release "$greeting"

step cargo-test 800 cargo test --workspace
expect cargo-test "test tests::answer_is_right ... ok"
expect cargo-test "test tests::the_macro_made_the_greeting ... ok"
expect cargo-test "test tests::a_panic_unwinds ... ok"

# A program with an error has to fail, with the compiler's message.
echo 'fn main() { let n: u32 = "text"; }' > /tmp/wrong.rs
step rustc-refuses 120 sh -c '! rustc -o /tmp/wrong /tmp/wrong.rs'
expect rustc-refuses "error[E0308]: mismatched types"

rm -rf "$WORK" "$CARGO_HOME"
echo RUST-ON-NARF-DONE
