#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

set -eu

export CARGO_TERM_COLOR=always
export RUSTFLAGS=""
export XTASK_QEMU_NO_BALLOON=1
export NARF_QEMU_MEM_MB=2048

# By default this reproduces the FULL CI gate. Pass `--affected` to run only
# the jobs `cargo narf ci affected` says the working-tree diff can touch (the
# same computation CI's `changes` job uses), so local pre-push checks match
# what CI will actually run on the PR. `--base <ref>` overrides the diff base
# (default origin/main).
AFFECTED=0
BASE="origin/main"
for arg in "$@"; do
  case "$arg" in
    --affected) AFFECTED=1 ;;
    --base=*) BASE="${arg#--base=}" ;;
    -h|--help)
      echo "usage: $0 [--affected] [--base=<git-ref>]"
      echo "  (no args)   run the full CI gate"
      echo "  --affected  run only the jobs affected by the diff vs --base"
      exit 0
      ;;
    *) echo "unknown arg: $arg" >&2; exit 2 ;;
  esac
done

FULL=true
RUN_CLIPPY=true
RUN_BOOT_SMOKE=true
RUN_MUSL=true
RUN_NET=true
RUN_KERNEL_TEST=true
RUN_GPU_TESTS=true
RUN_FEATURE_MATRIX=true
ARCHES='["x86_64","aarch64"]'
CLIPPY_ARCHES="$ARCHES"
SUBS=""

if [ "$AFFECTED" = 1 ]; then
  echo "Computing affected jobs vs $BASE ..."
  # `--event pull_request` so local pruning matches a PR (push/main forces
  # full). `--format github` prints `name=value` lines to stdout.
  PLAN="$(cargo narf ci affected --format github --event pull_request --base "$BASE")"
  echo "$PLAN"
  get() { printf '%s\n' "$PLAN" | grep "^$1=" | cut -d= -f2-; }
  FULL="$(get full)"
  RUN_CLIPPY="$(get run_clippy)"
  RUN_BOOT_SMOKE="$(get run_boot_smoke)"
  RUN_MUSL="$(get run_musl_demo)"
  RUN_NET="$(get run_net_smoke)"
  RUN_KERNEL_TEST="$(get run_kernel_test)"
  RUN_GPU_TESTS="$(get run_gpu_tests)"
  RUN_FEATURE_MATRIX="$(get run_feature_matrix)"
  ARCHES="$(get test_arches)"
  CLIPPY_ARCHES="$(get clippy_arches)"
  SUBS="$(get subsystems)"
fi

# should <bool>  → true when a full run is requested or the gate is set.
should() { [ "$FULL" = "true" ] || [ "$1" = "true" ]; }
# arch_on <arch> → true when that arch is in the affected arch set.
arch_on() { printf '%s' "$ARCHES" | grep -q "\"$1\""; }
# clippy_on <arch> → the same for the arches clippy covers.
clippy_on() { printf '%s' "$CLIPPY_ARCHES" | grep -q "\"$1\""; }

set -x

# ── always-on: cheap and catch everything (incl. the affected unit tests) ──
echo "Running fmt"
cargo fmt --all -- --check

echo "Running host tests"
# Single source of truth for the host-test gate; also what CI's host-tests job
# runs. Covers narf-lib, narf-hid, the BPF host-testable crates, cargo narf (which
# includes the `affected` unit tests), and the isolated login-core workspace.
cargo narf test host-test

if should "$RUN_CLIPPY"; then
  echo "Running clippy (x86_64)"
  cargo clippy -p narf-frame --target x86_64-unknown-none -Zbuild-std=core,compiler_builtins,alloc -Zbuild-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128 --features boot-smoke,cgroup-all -- -D warnings

  if clippy_on aarch64; then
    echo "Running clippy (aarch64)"
    cargo clippy -p narf-frame --target aarch64-unknown-none -Zbuild-std=core,compiler_builtins,alloc -Zbuild-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128 --features boot-smoke,cgroup-all -- -D warnings
  fi

  # Clippy the TEST code too. The two stages above build with
  # `boot-smoke,cgroup-all`, which compiles none of the `kernel-test`-gated
  # modules — and in a project where the in-kernel test suites are a first-class
  # deliverable, that left the majority of the test code unlinted. It had
  # already drifted: `bpf/src/idreg.rs` plus sites across `drivers/gpu`,
  # `drivers/usb`, `drivers/wireless` and `bluetooth` were failing `-D warnings`
  # under this feature set while every gate we ran stayed green.
  echo "Running clippy (x86_64, kernel-test)"
  cargo clippy -p narf-frame --target x86_64-unknown-none -Zbuild-std=core,compiler_builtins,alloc -Zbuild-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128 --features kernel-test,cgroup-all -- -D warnings

  if clippy_on aarch64; then
    echo "Running clippy (aarch64, kernel-test)"
    cargo clippy -p narf-frame --target aarch64-unknown-none -Zbuild-std=core,compiler_builtins,alloc -Zbuild-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128 --features kernel-test,cgroup-all -- -D warnings
  fi
fi

if should "$RUN_BOOT_SMOKE"; then
  echo "Running boot-smoke (x86_64)"
  cargo narf test boot-smoke --arch=x86_64

  if arch_on aarch64; then
    echo "Running boot-smoke (aarch64)"
    cargo narf test boot-smoke --arch=aarch64
  fi
fi

if should "$RUN_MUSL"; then
  echo "Running musl-demo (x86_64, all groups)"
  XTASK_RI_PROMPT_TIMEOUT_SECS=900 XTASK_RI_ECHO_TIMEOUT_SECS=900 cargo narf smoke musl-demo --arch=x86_64
fi

if should "$RUN_NET"; then
  echo "Running net-smoke (x86_64)"
  XTASK_RI_PROMPT_TIMEOUT_SECS=900 cargo narf smoke net-smoke --arch=x86_64
fi

if should "$RUN_KERNEL_TEST"; then
  echo "Running kernel-test (x86_64)"
  # Full runtime feature set so the container / PID-namespace kernel tests
  # (e.g. the pid_ns translation suite) actually EXECUTE — cgroup-all alone
  # leaves `container`-gated tests compiled-but-unregistered. Linux-compatible
  # behaviour is unconditional now, so there is no feature to add for it.
  # In --affected mode a non-empty subsystem filter runs only the relevant tests.
  if [ -n "$SUBS" ] && [ "$FULL" != "true" ]; then
    XTASK_QEMU_TIMEOUT_SECS=2400 XTASK_BOOT_SMOKE_TIMEOUT_SECS=1200 cargo narf test test --arch=x86_64 --features cgroup-all,container --subsystem "$SUBS" --exclude-subsystem drivers/gpu
  else
    XTASK_QEMU_TIMEOUT_SECS=2400 XTASK_BOOT_SMOKE_TIMEOUT_SECS=1200 cargo narf test test --arch=x86_64 --features cgroup-all,container --exclude-subsystem drivers/gpu
  fi

  # aarch64 too. CI's kernel-test job is a matrix over BOTH arches while this
  # script ran only x86_64, so every aarch64-only failure was invisible from
  # the local gate and could surface for the first time in CI. That is not
  # hypothetical: a batch of them did, and each was a real arch difference —
  # fixtures handing kernel pointers to `validate_user_range` (which only
  # passes on x86_64, where kernel data sits in the low identity map), and
  # tests hardcoding the legacy path syscalls that arm64 does not wire.
  #
  # Runs after the x86_64 pass, not beside it: two QEMU instances collide on
  # the NVMe image write lock, and that failure reads like a test failure.
  if arch_on aarch64; then
    echo "Running kernel-test (aarch64)"
    if [ -n "$SUBS" ] && [ "$FULL" != "true" ]; then
      XTASK_QEMU_TIMEOUT_SECS=2400 XTASK_BOOT_SMOKE_TIMEOUT_SECS=1200 cargo narf test test --arch=aarch64 --features cgroup-all,container --subsystem "$SUBS" --exclude-subsystem drivers/gpu
    else
      XTASK_QEMU_TIMEOUT_SECS=2400 XTASK_BOOT_SMOKE_TIMEOUT_SECS=1200 cargo narf test test --arch=aarch64 --features cgroup-all,container --exclude-subsystem drivers/gpu
    fi
  fi

  # GPU fixtures, mirroring CI's kernel-test-gpu job: the primary
  # invocations above exclude `drivers/gpu` (the exclusion composes
  # with the affected filter), and this shard runs exactly that group,
  # so the union is the full suite and a GPU-fixture hang (issue #879)
  # costs only this shard's smaller cap. `--kernel-tests-only` because
  # the primary invocation already ran the production boot postflight.
  if should "$RUN_GPU_TESTS"; then
    echo "Running kernel-test GPU shard (x86_64)"
    XTASK_QEMU_TIMEOUT_SECS=1200 cargo narf test test --arch=x86_64 --features cgroup-all,container --subsystem drivers/gpu --kernel-tests-only

    if arch_on aarch64; then
      echo "Running kernel-test GPU shard (aarch64)"
      XTASK_QEMU_TIMEOUT_SECS=1200 cargo narf test test --arch=aarch64 --features cgroup-all,container --subsystem drivers/gpu --kernel-tests-only
    fi
  fi
fi

if should "$RUN_FEATURE_MATRIX"; then
  echo "Running feature checks"
  # Keep this list identical to the `features:` matrix in
  # .github/workflows/ci.yml — a combination checked here but not there (or
  # the reverse) is a gate that only one of the two can catch.
  cargo check -p narf-userspace --no-default-features
  cargo check -p narf-userspace --no-default-features --features 'container'
  cargo check -p narf-userspace --no-default-features --features 'cgroup'
  cargo check -p narf-userspace --no-default-features --features 'container,cgroup'

  # The same sweep for the KERNEL crate, which the userspace-only checks above
  # cannot cover: `narf-frame` is where cross-crate hook installation lives, so a
  # feature that forwards to one dependency but not another breaks *here* and
  # nowhere else. `container,cgroup` did exactly that — `frame`'s `cgroup` reached
  # `narf-userspace` and `narf-filesystem` but not `narf-scheduler`, so
  # `cross_crate_init` compiled calls to items that were configured out. It built
  # under `cgroup-all` (which reaches scheduler via `narf-filesystem/cgroup-memory`)
  # and under `container` alone, so every gate we ran was green while the
  # documented Fedora/systemd boot command was broken.
  #
  # `cargo check` on the kernel target needs the build-std flags; these are the
  # same ones the clippy stages above use.
  KFLAGS="-Zbuild-std=core,compiler_builtins,alloc -Zbuild-std-features=compiler-builtins-mem,compiler-builtins-no-f16-f128"
  for f in 'container' 'cgroup' 'container,cgroup' 'cgroup-all' 'container,cgroup-all'; do
    echo "  narf-frame --features $f"
    # shellcheck disable=SC2086
    cargo check -p narf-frame --target x86_64-unknown-none $KFLAGS --features "$f"
  done
fi

set +x
echo "ALL CI TESTS PASSED"
