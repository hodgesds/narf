<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Reporting bugs

NARF is early software. If it fails to boot, misbehaves on your
hardware, or does something surprising, a good bug report is the
fastest way to get it fixed — and the easiest way to file one is
the `narf bug-report` command.

## The easy way: `narf bug-report`

From a Linux host (after rebooting back to Linux when NARF fails to
boot), or from a checkout:

```sh
cargo narf report --title "wifi not detected" --symptom "no wlan interface appears after boot" --device 14c3:0616
# alias: cargo narf bug-report ...
```

Once NARF is installed as a native package, the same command is
available as `narf bug-report` with no Rust toolchain or checkout.
A future version will also run from inside NARF itself; for now the
host-side path is the supported one.

What the command does, in order:

1. **Collects** diagnostics — only the allow-list below, nothing else.
2. **Redacts** them (hostnames, usernames, home-directory paths,
   MAC addresses, UUIDs).
3. **Shows you a preview** of exactly what will be posted, including
   the attached diagnostics file. The preview is mandatory: it is
   printed even with `--yes`, and `--dry-run` / `--print-only`
   prints it and exits without posting.
4. **Asks** before posting. The prompt defaults to No.
5. **Posts** a public GitHub issue in `hodgesds/narf` via the `gh`
   CLI (your own GitHub account), or via `GH_TOKEN` with curl if
   `gh` is not authenticated, or prints the report for manual
   filing if neither is available. No token is ever stored by the
   command.

Useful flags: `--device 14c3:0616` (repeatable; append
`:works`, `:partial`, `:fails`, or `:untested` to set the device
status), `--repro` for steps to reproduce, `--edit` to open
`$EDITOR` on the rendered body before the preview, `--save DIR`
to write the body and `narf-report.json` locally instead of
posting, and `--narf-version` / `--narf-commit` /
`--kernel-release` to override what the command detects.

## What is collected (allow-list)

Exactly this, and nothing else:

- NARF version, architecture, install channel (tagged release or
  head), and kernel tip/commit when known — never guessed.
- NARF kernel release (the UTS string, e.g. `7.0.0-narf`) when
  known. This is separate from the release version: the release
  version is what was installed, the kernel release is what
  `uname -r` reports under NARF.
- Host distro and version (`/etc/os-release`), host Linux kernel
  release (`uname -r`), CPU model, total memory.
- Secure Boot state — enabled or disabled only, never keys or
  certificates.
- `narf-uefi status` output.
- `lspci -nn` and `lspci -k` output (numeric vendor:device IDs,
  class codes, bound driver) and `lsusb` output (numeric
  vendor:product IDs). Plain invocations only — never `lspci -vvv`.
- The last 50 lines of a saved NARF boot log, if one exists at a
  documented location; otherwise this section is omitted entirely.
- Your own words: a short title, a symptom description, and
  optionally steps to reproduce.

The structured metadata (schema version 1) is carried both as an
attached `narf-report.json` file and as a ````narf-report` block
at the top of the issue body. If the two ever disagree, the
attachment wins. See `.github/ISSUE_TEMPLATE/bug-report.yml` for
the matching web form.

## What is never collected

- Serial numbers of any kind (disk, board, SMBIOS — `dmidecode`
  is never run).
- MAC addresses, IP addresses, SSIDs, Bluetooth pairings. The
  command never runs `ip link`, `ip a`, `iw`, or `nmcli`.
- Usernames, hostnames, home-directory paths, or anything under
  `$HOME`.
- Full logs (no full boot log, no `journalctl` dump, no
  `/var/log` sweep).
- Network configuration, environment variables, shell history,
  browser data.
- Firmware keys, Secure Boot keys/certificates, LUKS headers or
  keys, TPM state, EDID blobs.

The redactor runs on every collected byte before it is shown,
saved, or posted, and the preview step is the backstop: read it
before answering yes.

## Reading a saved panic

When NARF panics on a machine that booted through UEFI, it saves the end of the
kernel log, with the panic report last, in EFI variables. They take about
10 KiB and hold a little more of the log than that, since they are compressed.
They stay there over a restart and a power-off. The format is the one Linux's
`efi_pstore` uses, so either system can read them.

After the restart, as root in NARF or in Linux:

```sh
# Where nothing has mounted it yet:
mount -t pstore pstore /sys/fs/pstore
ls -l /sys/fs/pstore
cat /sys/fs/pstore/dmesg-efi_pstore-*
```

If the directory is empty in Linux, load the backend with
`modprobe efi_pstore`. On a system with systemd, `systemd-pstore.service` may
have moved the files to `/var/lib/systemd/pstore/` at boot. Look there too.

Each file is one part of a dump. The first line says which, for example
`Panic#1 Part1`. Part 1 is the newest: it ends with the panic. Read the parts
from the highest number down to 1 to get the log in order. A crash in kernel
code leaves two dumps, `Oops#1` and `Panic#2`.

Delete the files once you have a copy. That erases the variables, which take
up space in the firmware's small store. NARF saves nothing when less than
5 KiB would stay free there.

The log can hold device names, serial numbers and addresses. Read it before you
post it. `narf bug-report` does not collect it.

Boot parameters, the same as in Linux:

| Parameter | Effect |
| --- | --- |
| `panic=N` | Restart N seconds after a panic. A negative N restarts at once. 0, the default, stays on the report. |
| `panic_sys_info=mem` | Print the free memory after the report. NARF has no report for Linux's other names. |
| `panic_console_replay` | Print the whole log once more after the report, on the screen and the serial port. |
| `pstore.kmsg_bytes=N` | How much of the log to save. |
| `pstore.compress=none` | Save the log as plain text, which holds less of it. |
| `efi_pstore.record_size=N` | Bytes per variable, at least 1024. |
| `efi_pstore.pstore_disable=1` | Save nothing in EFI variables. |
| `printk.always_kmsg_dump=1` | Save the log on an orderly restart too. |

`nmi_watchdog=panic` and `softlockup_panic=1` turn a stuck CPU into a panic, but
only in a kernel built with `--features stall-watchdog`. The usual builds have
no lockup detector, and there these parameters do nothing.

With `narf.disks=root-ro` NARF writes no EFI variable, so it saves nothing and
deletes nothing. The files that are there can still be read.

If nothing was saved, take a photo of the screen: the report stays on it.

## Issues are public

Every report filed this way is a **public GitHub issue**. The
preview header says so, and the confirmation prompt defaults to
No. If something in the preview should not be public, delete it
with `--edit` before posting, or use `--save` and file manually.

## Filing manually

Prefer not to run the command? Use the
[bug-report template](../.github/ISSUE_TEMPLATE/bug-report.yml)
on GitHub and fill in the same fields by hand: environment
(NARF version, arch, tip, distro, install method), hardware
(PCI/USB IDs), symptom, `narf-uefi status` output, and at most
the last 50 lines of a boot log. A ````narf-report` block with
the same schema is optional for manual filers but makes the
issue searchable by hardware.

## Before filing: check for duplicates

The command searches open issues for the same PCI vendor:device
ID before posting and prints any matches in the preview ("possibly
related: #N, #M — post anyway?"). You decide. You can also search
yourself: paste the ID (e.g. `14c3:0616`) into the GitHub issue
search — it appears in the structured metadata block at the top
of CLI-filed reports.
