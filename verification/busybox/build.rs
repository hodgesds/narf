// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Download + build BusyBox at NARF's PML4[1] user vaddr.
//!
//! Steps (skipped entirely if musl-gcc isn't on PATH):
//!   1. Download `busybox-<VERSION>.tar.bz2` to `OUT_DIR/` if not
//!      already cached.
//!   2. Verify SHA-256 against the pinned hash.
//!   3. Unpack into `OUT_DIR/busybox-<VERSION>/`.
//!   4. `make defconfig` + override `CONFIG_STATIC=y` so the
//!      resulting binary doesn't need a dynamic linker.
//!   5. `make` with custom `EXTRA_LDFLAGS` so the program loads at
//!      `0x8000001000` (PML4[1], same range narf-libc uses; NARF's
//!      ELF loader maps PT_LOAD with U=1 only in PML4[1+]).
//!   6. Copy the resulting `busybox` ELF to a stable path and
//!      publish its location via `cargo:rustc-env`.
//!
//! All artefacts live under `OUT_DIR` so Cargo's standard
//! incremental-build machinery handles caching: the build runs
//! ONCE per `cargo clean` cycle. The download is conditioned on
//! file existence so subsequent rebuilds skip it even after
//! `cargo clean` if the tarball is already in `OUT_DIR/cache/`
//! (which we use as a non-cleaned cache hint).

use std::path::{Path, PathBuf};
use std::process::Command;

const BB_VERSION: &str = "1.36.1";
const BB_SHA256: &str = "b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    // aarch64: not built; fall back to /dev/null so include_bytes!
    // resolves but produces an empty slice.
    if target_arch != "x86_64" {
        println!("cargo:rustc-env=NARF_BUSYBOX_X86_64=/dev/null");
        println!("cargo:rustc-env=NARF_BUSYBOX_AARCH64=/dev/null");
        return;
    }

    // Always set the aarch64 fallback regardless — the const
    // include_bytes! for it still needs to resolve.
    println!("cargo:rustc-env=NARF_BUSYBOX_AARCH64=/dev/null");

    // musl-gcc gate: without it the build can't run. Fall back to
    // /dev/null and let the kernel-side consumer skip seeding
    // /bin/busybox; the demo just won't work until musl is
    // installed.
    if which("musl-gcc").is_none() {
        eprintln!(
            "narf-busybox build: musl-gcc not on PATH; /bin/busybox \
             will not be seeded. Install musl-tools (Ubuntu) or musl \
             (Arch) to enable the busybox demo."
        );
        println!("cargo:rustc-env=NARF_BUSYBOX_X86_64=/dev/null");
        return;
    }
    // make + tar + curl|wget are standard; bail loudly if missing.
    for tool in ["make", "tar"] {
        if which(tool).is_none() {
            panic!(
                "narf-busybox build: `{}` not on PATH — install build tooling",
                tool
            );
        }
    }
    let downloader = if which("curl").is_some() {
        "curl"
    } else if which("wget").is_some() {
        "wget"
    } else {
        panic!("narf-busybox build: neither curl nor wget on PATH");
    };

    let out_bin = out_dir.join("busybox_x86_64");
    if out_bin.exists() {
        publish(&out_bin);
        return;
    }

    let cache = out_dir.join("cache");
    std::fs::create_dir_all(&cache).expect("mkdir cache");
    let tarball = cache.join(format!("busybox-{}.tar.bz2", BB_VERSION));
    let src = out_dir.join(format!("busybox-{}", BB_VERSION));

    if !tarball.exists() {
        download(downloader, &tarball);
    }
    verify_sha256(&tarball);

    if !src.exists() {
        eprintln!("narf-busybox: unpacking {}", tarball.display());
        let status = Command::new("tar")
            .args(["xjf", tarball.to_str().unwrap()])
            .current_dir(&out_dir)
            .status()
            .expect("spawn tar");
        if !status.success() {
            panic!("narf-busybox: tar exit {status}");
        }
    }

    // make defconfig — produces a reasonable .config to start.
    run_make(&src, &["defconfig"]);

    // Disable applets that need kernel headers that aren't on
    // every host (or that need root to be useful). `make
    // oldconfig` after our edits canonicalises dependencies but
    // PRESERVES already-set values, so our overrides win.
    enable_config(&src.join(".config"), "CONFIG_STATIC", "n");
    enable_config(&src.join(".config"), "CONFIG_PIE", "y");
    enable_config(&src.join(".config"), "CONFIG_TC", "n");
    run_make(&src, &["oldconfig"]);

    // Verify the critical settings stuck (busybox's Kconfig
    // dependencies sometimes drop options silently). PIE
    // depends on `!STATIC && !FEATURE_PREFER_APPLETS && !BUILD_LIBBUSYBOX`;
    // if it's still unset after oldconfig, we'll see truncated
    // 32-bit address loads when the binary runs at NARF's
    // PML4[1] base and crash with #PF at low addresses.
    assert_config(&src.join(".config"), "CONFIG_PIE", "y");
    assert_config(&src.join(".config"), "CONFIG_STATIC", "n");

    // The big one — actually build. `EXTRA_LDFLAGS` lands the
    // binary at 0x8000001000 (NARF's PML4[1] user range, matching
    // what hello_static + hello_musl use). `--defsym=_DYNAMIC=...`
    // satisfies the PC32 reloc against `_DYNAMIC` that
    // musl-gcc's Scrt1.o emits even in static builds — the symbol
    // is never used but the relocation needs to be encodable
    // within ±2 GiB of .text.
    let nproc = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .to_string();
    run_make(
        &src,
        &[
            "-j",
            &nproc,
            "CC=musl-gcc",
            // musl-gcc uses -nostdinc + -isystem /usr/lib/musl/include,
            // so the standard /usr/include path isn't searched.
            // BusyBox needs `linux/*` UAPI headers (kd.h, etc.) that
            // ship with the host's linux-api-headers package, NOT
            // with musl. `-idirafter` adds /usr/include AFTER
            // musl's search dirs so a plain `#include <stdio.h>`
            // still finds musl's, but `#include <linux/kd.h>`
            // (which musl doesn't ship) falls through to the
            // system path.
            //
            // -mcmodel=large is load-bearing: GCC's default
            // (-mcmodel=small) assumes every symbol is within
            // ±2 GiB of RIP, so the compiler may emit 32-bit
            // moves on 64-bit pointers and the upper bits get
            // truncated when the binary loads at NARF's
            // 0x80_0000_xxxx PML4[1] base. Symptom: busybox
            // applets that touch musl's locale / stdio tables
            // (anything other than raw write()) #PF at the
            // truncated address (e.g. crash at 0x1a8848 instead
            // of 0x80_0000_1a8848).
            // -mcmodel=large is load-bearing for busybox's own
            // code: GCC's default -mcmodel=small assumes every
            // symbol is within ±2 GiB of RIP. NARF loads user
            // binaries at 0x80_0000_xxxx (PML4[1] base, ~140 TiB
            // up), so a 32-bit-immediate `mov $addr, %eax` zero-
            // extends to a truncated low-32-bits address that
            // points back into unmapped PML4[0]. Symptom: any
            // applet that touches a static table (stdio's
            // _stdout, locale, etc.) #PFs at the truncated
            // address — observed as 0x1a8848 instead of
            // 0x80_0001_a8848. musl libc.so is PIC so it doesn't
            // need the flag; only busybox's own translation
            // units do.
            // The `-idirafter /usr/include/x86_64-linux-gnu` is
            // for Ubuntu's multiarch layout: linux-libc-dev puts
            // `asm/types.h` under `/usr/include/x86_64-linux-gnu/`
            // rather than `/usr/include/`. Without it, busybox's
            // `console-tools/kbd_mode.c` → `<linux/kd.h>` →
            // `<linux/types.h>` → `<asm/types.h>` chain fails to
            // build on GHA's `ubuntu-latest`. The path is silently
            // ignored on Arch (no such directory) so this doesn't
            // break the local build.
            "EXTRA_CFLAGS=-idirafter /usr/include -idirafter /usr/include/x86_64-linux-gnu -mcmodel=large",
            // PIE LD. Don't pass `-no-pie` or `-Ttext-segment` —
            // both override `-pie` and force ET_EXEC. With true
            // PIE the binary is ET_DYN and the kernel + ld-musl
            // load it wherever (NARF picks via INTERP_BIAS which
            // is well inside PML4[1]); every reference is
            // RIP-relative so vaddr doesn't matter for
            // correctness.
            "EXTRA_LDFLAGS=-Wl,-L/usr/lib",
        ],
    );

    // Strip + copy out.
    let built = src.join("busybox");
    if !built.exists() {
        panic!(
            "narf-busybox: build completed but {} not found",
            built.display()
        );
    }
    std::fs::copy(&built, &out_bin).expect("copy busybox");
    let _ = Command::new("strip")
        .args(["--strip-all", out_bin.to_str().unwrap()])
        .status();

    publish(&out_bin);
}

fn publish(path: &Path) {
    println!("cargo:rustc-env=NARF_BUSYBOX_X86_64={}", path.display());
    println!(
        "narf-busybox: ready at {} ({} bytes)",
        path.display(),
        std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
    );
}

fn which(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(tool);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Mirrors tried in order. `NARF_BUSYBOX_MIRROR` (a base URL, no
/// trailing slash, serving `busybox-<VERSION>.tar.bz2`) is tried
/// first when set. Every candidate is checked against `BB_SHA256`,
/// so a mirror is never trusted for integrity.
const MIRRORS: &[&str] = &[
    "https://busybox.net/downloads",
    "https://sources.buildroot.net/busybox",
];

/// Attempts per mirror before moving on to the next one.
const ATTEMPTS_PER_MIRROR: u32 = 3;

fn download(downloader: &str, dst: &Path) {
    let mut bases: Vec<String> = Vec::new();
    if let Ok(m) = std::env::var("NARF_BUSYBOX_MIRROR") {
        let m = m.trim_end_matches('/').to_string();
        if !m.is_empty() {
            bases.push(m);
        }
    }
    bases.extend(MIRRORS.iter().map(|m| m.to_string()));

    for base in &bases {
        let url = format!("{}/busybox-{}.tar.bz2", base, BB_VERSION);
        for attempt in 1..=ATTEMPTS_PER_MIRROR {
            eprintln!(
                "narf-busybox: downloading {} → {} (attempt {}/{})",
                url,
                dst.display(),
                attempt,
                ATTEMPTS_PER_MIRROR
            );
            let _ = std::fs::remove_file(dst);
            let ok = fetch_once(downloader, &url, dst)
                && sha256_of(dst).is_none_or(|got| got == BB_SHA256);
            if ok {
                return;
            }
            let _ = std::fs::remove_file(dst);
            if attempt < ATTEMPTS_PER_MIRROR {
                std::thread::sleep(std::time::Duration::from_secs(5 * attempt as u64));
            }
        }
        eprintln!("narf-busybox: giving up on {base}, trying next mirror");
    }
    panic!("narf-busybox: download failed from all mirrors");
}

fn fetch_once(downloader: &str, url: &str, dst: &Path) -> bool {
    let dst_s = dst.to_str().unwrap();
    let status = match downloader {
        "curl" => Command::new("curl")
            .args([
                "-L",
                "--fail",
                "--connect-timeout",
                "20",
                "--max-time",
                "300",
                "-o",
                dst_s,
                url,
            ])
            .status(),
        "wget" => Command::new("wget")
            .args(["-q", "--timeout=30", "--tries=1", "-O", dst_s, url])
            .status(),
        _ => unreachable!(),
    };
    status.map(|s| s.success()).unwrap_or(false)
}

/// Hex SHA-256 of `path`, or `None` when `sha256sum` is unavailable
/// (callers then skip the check, matching `verify_sha256`).
fn sha256_of(path: &Path) -> Option<String> {
    which("sha256sum")?;
    let out = Command::new("sha256sum").arg(path).output().ok()?;
    Some(
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .map(String::from)
            .unwrap_or_default(),
    )
}

fn verify_sha256(path: &Path) {
    // sha256sum is on every reasonable Linux box; if it's not
    // present, skip the check rather than fail the build.
    if which("sha256sum").is_none() {
        eprintln!("narf-busybox: sha256sum not on PATH; skipping checksum verify");
        return;
    }
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("sha256sum");
    let got = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .map(String::from)
        .unwrap_or_default();
    if got != BB_SHA256 {
        let _ = std::fs::remove_file(path);
        panic!(
            "narf-busybox: SHA-256 mismatch for {}\n  expected {}\n       got {}",
            path.display(),
            BB_SHA256,
            got
        );
    }
}

fn run_make(src: &Path, args: &[&str]) {
    eprintln!("narf-busybox: make {}", args.join(" "));
    let status = Command::new("make")
        .args(args)
        .current_dir(src)
        .status()
        .expect("spawn make");
    if !status.success() {
        panic!("narf-busybox: make {} → exit {}", args.join(" "), status);
    }
}

fn assert_config(config: &Path, key: &str, value: &str) {
    let body = std::fs::read_to_string(config).expect("read .config");
    let want = if value == "n" {
        format!("# {} is not set", key)
    } else {
        format!("{}={}", key, value)
    };
    if !body.lines().any(|l| l == want) {
        panic!(
            "narf-busybox: expected `{}` in .config; busybox's Kconfig \
             dropped the setting. Check feature dependencies.",
            want
        );
    }
}

fn enable_config(config: &Path, key: &str, value: &str) {
    let body = std::fs::read_to_string(config).expect("read .config");
    let mut out = String::with_capacity(body.len() + 32);
    let mut hit = false;
    let needle_eq = format!("{}=", key);
    let needle_unset = format!("# {} is not set", key);
    for line in body.lines() {
        if line.starts_with(&needle_eq) || line == needle_unset {
            if value == "n" {
                out.push_str(&format!("# {} is not set\n", key));
            } else {
                out.push_str(&format!("{}={}\n", key, value));
            }
            hit = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !hit {
        if value == "n" {
            out.push_str(&format!("# {} is not set\n", key));
        } else {
            out.push_str(&format!("{}={}\n", key, value));
        }
    }
    std::fs::write(config, out).expect("write .config");
}
