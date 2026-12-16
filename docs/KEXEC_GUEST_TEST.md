# Guest-kexec validation harness (#4008 slice 6)

`packaging/test-kexec-guest.sh` is the scripted QEMU test for the
Linux → NARF kexec path: boot a Linux guest, `kexec -l` the NARF
bzImage from inside it, `kexec -e`, and require NARF serial evidence
**after** the guest's exec marker. Ordering is the verdict — a banner
printed before `kexec -e` proves nothing, and the classifier rejects
it.

## Status (honest)

- The harness takes the bzImage as an input file, so it does not
  depend on slice 1b image emission (#4056, `cargo narf build
  bzimage`) landing first — but producing a real NARF bzImage to feed
  it does. Until #4056 merges there is nothing real to point it at.
- The harness has **not yet been executed** against a real Linux
  guest + NARF bzImage. No boot claim. What has run is
  `--self-test`: marker classification (pass, banner-before-exec
  rejection, no-guest, load-fail, exec-fail, exec-no-banner),
  bzImage header acceptance/rejection (an ELF is refused up front),
  and guest-initramfs staging, all on synthetic inputs.
- CI wiring is deferred until #4056 merges and a Linux guest kernel
  artifact is pinned; the script is already non-interactive with
  distinct exit codes for that wiring.

## Prerequisites

Host: `qemu-system-x86_64`, `gzip`, `timeout`, and either `cpio` or
`python3` (newc fallback). `/dev/kvm` is used when writable;
otherwise TCG with a warning.

Inputs you supply:

- **NARF bzImage** — from slice 1b once merged. The harness checks
  the setup-header boot flag (`0xAA55` at `0x1fe`) and `HdrS` magic
  (at `0x202`) and refuses anything else, so a kernel ELF fails here
  with a named reason instead of inside the guest.
- **Linux guest kernel** — x86_64 bzImage with `CONFIG_KEXEC=y` and a
  serial console. Lockdown/Secure Boot signature enforcement is a
  slice 5 question; this harness runs SB-off, as scoped.
- **Static busybox + static kexec** (kexec-tools) for the guest
  initramfs. Dynamic binaries have no loader there; the harness
  warns when `file` says a supplied binary is dynamically linked.
- Optionally a **NARF initrd**, passed through `kexec --initrd`.

## Run

```sh
packaging/test-kexec-guest.sh \
    --bzimage target/narf-bzimage \
    --linux-kernel /path/to/linux-bzImage \
    --narf-initrd /path/to/narf-initrd \
    --kexec /path/to/static/kexec \
    --busybox /path/to/static/busybox \
    --cpus 4 --timeout 300 --log /tmp/kexec-serial.log
```

Defaults: `--append "console=ttyS0 init=/usr/lib/systemd/systemd"`
(the append string is transport only; NARF interprets its own
cmdline namespace), `--expect "hello from a bare kernel"` (the first
banner every boot path prints — proves entry shim + `boot_params`
parser + `_start` handoff), 2 vCPUs, 2048 MiB, 180 s timeout. Pass a
later `--expect` marker from the image under test for a
userspace-reached verdict instead of banner-only.

The guest initramfs is generated per run: busybox, kexec, the NARF
bzImage (and initrd) embedded, `/init` mounts proc/sys/dev, prints
the markers below, loads, syncs, and execs. The append string
travels as a file inside the initramfs, never as interpolated shell.

## Markers and exit codes

Guest markers on the serial log, in order:
`NARF-KEXEC-GUEST-READY`, `NARF-KEXEC-LOAD-OK` (or `-LOAD-FAIL`),
`NARF-KEXEC-EXEC` (or `-EXEC-FAIL` if `kexec -e` returns). PASS
requires the `--expect` regex on a line strictly after
`NARF-KEXEC-EXEC`.

| Exit | Meaning |
|---|---|
| 0 | PASS — expected evidence after the exec marker |
| 1 | FAIL — guest ran, kexec path failed (classification printed) |
| 2 | Usage/prerequisite error — missing tool/input, non-bzImage |
| 3 | Timeout with no guest marker at all |

`--classify LOG` re-judges an existing serial log without booting;
`--self-test` runs the synthetic-input checks.

## What to observe for slices 3 and 4

The first real runs are also the evidence-gathering pass for AP
bringup (slice 3) and device-state tolerance (slice 4); record from
the serial log rather than assuming:

- **APs:** run `--cpus 1`, then `--cpus 4`. Linux parks/shuts down
  APs before kexec; compare NARF's reported CPU count and AP bringup
  lines between the two, and against a firmware boot of the same
  image. A BSP-APIC-id assumption would show up here first.
- **Devices:** QEMU devices are quiesced by Linux drivers before
  kexec, a state firmware boot never produces. Note any probe that
  hangs, errors, or behaves differently from the firmware-boot log
  (storage, network, GPU/display, IOMMU translation left on or off
  by Linux). Each divergence is a slice 4 audit item, filed against
  #4008 — not fixed by loosening this harness's expectations.
- **Memory map:** e820 as Linux/purgatory presents it vs firmware;
  the parser carves kernel/initrd/zero-page ranges out of usable
  RAM, so usable-RAM totals will differ from firmware boot by
  design. A large unexplained delta is a parser bug signal.

## Remainder after this harness

1. Execute it once #4056 lands (or against any real NARF bzImage)
   and record the verdict on #4008; fix what it finds in the shim /
   parser / AP / device paths, in their own slices.
2. Pin a Linux guest kernel + static busybox/kexec artifacts and
   wire a CI job (nightly/manual first; it is a full guest boot).
3. Real-hardware kexec (P14s) stays the slice 6 second half, after
   QEMU passes. The curl installer (slice 7) waits on both.
