# Guest-kexec validation harness (#4008 slice 6)

`packaging/test-kexec-guest.sh` is the scripted QEMU test for the
Linux → NARF kexec path (the source-kernel half that exists today;
NARF → NARF gets its own harness variant when NARF grows a kexec
source, #4274): boot a Linux guest, `kexec -c -l` the NARF
bzImage from inside it, `kexec -e`, and require NARF serial evidence
**after** the guest's exec marker. Ordering is the verdict — a banner
printed before `kexec -e` proves nothing, and the classifier rejects
it.

## Coverage

`.github/workflows/kexec-guest.yml` builds the static `kexec-demo`
bzImage and runs `--uname-both --cpus 4`. That checks userspace entry.
The separate `--driver-modules` mode below exercises devices across
the handoff. `--self-test` only checks synthetic inputs.

## Prerequisites

Host: `qemu-system-x86_64`, `gzip`, `timeout`, and either `cpio` or
`python3` (newc fallback). `/dev/kvm` is used when writable;
otherwise TCG with a warning.

Inputs you supply:

- **NARF bzImage** — from `cargo narf build bzimage`. The harness checks
  the setup-header boot flag (`0xAA55` at `0x1fe`) and `HdrS` magic
  (at `0x202`) and refuses anything else, so a kernel ELF fails here
  with a named reason instead of inside the guest.
- **Linux guest kernel** — x86_64 bzImage with `CONFIG_KEXEC=y` and a
  serial console. Lockdown/Secure Boot signature enforcement is a
  slice 5 question; this harness runs SB-off, as scoped.
- **Static busybox + kexec-tools ≥ 2.0.30** for the guest initramfs.
  Older loaders can place the image below its 256 MiB link base
  (see [placement limits](KEXEC.md#honest-limits)). For a dynamic
  kexec binary, mirror the loader and libraries reported by `ldd` at
  their absolute paths under `--guest-libs DIR`.
- Optionally a **NARF initrd**, passed through `kexec --initrd`.

## Run

```sh
packaging/test-kexec-guest.sh \
    --bzimage target/narf-bzImage \
    --linux-kernel /path/to/linux-bzImage \
    --uname-both --append 'console=ttyS0 init=/bin/busybox -- sh /uname.sh' \
    --kexec /path/to/static/kexec \
    --busybox /path/to/static/busybox \
    --cpus 4 --timeout 300 --log /tmp/kexec-serial.log
```

Defaults: `--append "console=ttyS0 init=/usr/lib/systemd/systemd"`
(the append string is transport only; NARF interprets its own
cmdline namespace), `--expect "hello from a bare kernel"` (the first
banner every boot path prints), 2 vCPUs, 2048 MiB, 180 s timeout.
Even with the default banner, a pass requires both uname markers
and no panic after the exec marker.

The guest initramfs is generated per run: busybox, kexec, the NARF
bzImage (and initrd) embedded, `/init` mounts proc/sys/dev, prints
the markers below, loads, syncs, and execs. The append string
travels as a file inside the initramfs, never as interpolated shell.

## Exercise loadable drivers across kexec

Use a test kernel built with three in-tree modules. The config allows
these unsigned modules for this guest test. The static `kexec-demo`
preset has the same drivers built in and cannot substitute for it.

```sh
mkdir -p target
cat >target/kexec-drivers.toml <<'EOF'
[drivers.net]
e1000 = "m"
[drivers.storage]
nvme = "m"
[drivers.virtio]
blk = "m"
EOF
cargo narf build bzimage --arch=x86_64 --config target/kexec-drivers.toml \
    --append 'console=ttyS0 init=/bin/busybox -- sh /uname.sh' \
    --output target/narf-bzImage
cargo narf build bzimage --verify target/narf-bzImage
```

Set `MODULES` to the directory containing the three `.ko` files printed
by this build under `target/narf-compositions/<id>/modules/x86_64-unknown-none`.
The harness stages them in the NARF initramfs and sets `modules_load=`
and `init=` itself. Leave `qemu-static-ipv4` disabled. Use a static BusyBox
with `sh`, `insmod`, `ifconfig` (including status), `ip` (address and route),
`sleep`, `sync`, `head`, `tftp`, `uname` and `poweroff`.

On NARF the probe checks that `eth0` starts without IPv4. BusyBox
`ifconfig` assigns `10.0.2.15/25` and brings the link up. Both `ifconfig`
and `ip addr` must report that prefix. BusyBox `ip route` adds a default
route via `10.0.2.2` and checks that a lookup for `10.0.2.170` uses it.
The probe then prints `NARF-KEXEC-IPV4-OK eth0 10.0.2.15/25` before testing
the disks and fetching the on-link TFTP file.

Linux needs e1000, NVMe and virtio-blk too. For any drivers built as
Linux modules, place uncompressed `.ko` files matching the **guest**
kernel under `$GUEST_LIBS/linux-modules/` in lexical dependency order.
For example, with Debian 6.12 amd64 and built-in virtio PCI, use
`01-e1000.ko`, `02-nvme-auth.ko`, `03-nvme-core.ko`, `04-nvme.ko` and
`05-virtio_blk.ko`. Leave that subdirectory absent for built-in drivers.

```sh
packaging/test-kexec-guest.sh --driver-modules "$MODULES" \
    --bzimage target/narf-bzImage --linux-kernel "$LINUX_KERNEL" \
    --guest-libs "$GUEST_LIBS" --busybox "$BUSYBOX" --kexec "$KEXEC" \
    --cpus 4 --timeout 600 --log target/kexec-drivers.log
```

Q35 provides the ACPI MCFG table NARF needs to enumerate PCI devices.
Linux writes a marker to each scratch disk and fetches a file over
e1000 from QEMU's private TFTP directory. NARF must autoload and probe
all three modules, read Linux's markers, replace and read them back,
and fetch a second file. After QEMU exits the harness compares both
8 MiB images against the expected bytes. No host disks are attached.
Replaying with `--classify LOG --driver-modules "$MODULES"` checks
only the serial evidence.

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

1. Track CI and guest device results on #4008.
2. AP slice 3 audit finding (fixed with the CI wiring): AP bringup
   excluded MADT CPU 0 as "the BSP", but after kexec purgatory's CPU
   need not be MADT-first — `start_aps` now excludes the running
   CPU's actual APIC id (`current_apic_id`) from INIT-SIPI. The
   skipped MADT CPU 0 stays offline that boot; logical-id remapping
   so it can join as an AP is the remainder.
3. Device slice 4 audit so far: NVMe probe is reset-first
   (CC.EN clear + CSTS.RDY poll), so a Linux-quiesced controller is
   a state it already handles. IOMMU translation is opt-in
   (`iommu.passthrough=0`), so Linux leaving translation on is not
   assumed away — per-device DMA quiesce for GPU/wifi and the
   translated-by-default call (#1286) remain open.
4. Real-hardware kexec (P14s) stays the slice 6 second half, after
   QEMU passes. The curl installer (slice 7) waits on both.
