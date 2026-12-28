# Linux 7.3 compatibility sweep

## Reproduce the native syscall inventory

Run `python3 verification/linux_syscalls.py /path/to/linux-7.3` with
Python 3.9 or newer. The audit reads just two files from Linux
[v7.3](https://github.com/torvalds/linux/tree/c03c1a14507dfaf8b856c2608f9ac216021fc222)
and checks their SHA-256 digests before comparing each architecture.

* [x86_64](https://github.com/torvalds/linux/blob/v7.3/arch/x86/entry/syscalls/syscall_64.tbl)
  selects the `common` and `64` rows. x32 and i386 use different ABIs.
* [AArch64](https://github.com/torvalds/linux/blob/v7.3/scripts/syscall.tbl)
  also selects `renameat`, `rlimit` and `memfd_secret`, following
  [Makefile.syscalls](https://github.com/torvalds/linux/blob/v7.3/arch/arm64/kernel/Makefile.syscalls).

Empty entry points and `sys_ni_syscall` are reserved. The BPF syscall and
all three io_uring syscalls have separate designs and are excluded from
both the numerator and denominator.

The audit reads `LINUX_TABLE` and the installation labels in
`userspace/src/handlers`. It checks the first-match alias on AArch64
(`epoll_pwait` at 22), rejects unexpected numbers, duplicate or unparsed
rows, and checks the known gap list in both directions. Update `KNOWN`
when a mapping changes and supply an ABI test with that change.
The script sees source declarations. Feature selection, runtime dispatch,
struct layouts, return values and side effects need separate checks.

## First pass

| Native ABI | In scope | Unmapped at a7fe24a1c | Unmapped after fchroot |
| --- | ---: | ---: | ---: |
| x86_64 | 365 | 13 | 12 |
| AArch64 | 322 | 8 | 7 |

| Remaining numbers | What to check next |
| --- | --- |
| Both architectures | `acct`, `remap_file_pages`, `userfaultfd`, `map_shadow_stack`, `rseq_slice_yield`. Record the Linux configuration and architecture support before choosing expected errors. |
| x86_64 only | `ustat`, `sysfs`, `modify_ldt`, `iopl`, `ioperm`, `uretprobe`, `uprobe`. Separate legacy calls from architecture and tracing support. |
| AArch64 only | `swapon` and `swapoff` intentionally return `ENOSYS` until page tables support swap entries. See userspace §3.11. |

A number alone can conceal a gap. For example, `rseq` already has a
handler that intentionally returns `ENOSYS`. Test registration, scheduling
and return to userspace together with `rseq_slice_yield`.

## Behavior checks

Use an isolated guest for Linux comparisons. Record the kernel version,
ABI, configuration and credentials. Exercise the raw number, argument
widths, combined failures, and the observable state after success and
failure. Add equivalent NARF cases through `kernel_syscall_entry`.
For this pass run

```sh
cargo narf test test --arch=x86_64 --features cgroup-all,container \
  --kernel-tests-only --hw-profile=minimal \
  --subsystem syscall_abi/fchroot,syscall_abi/ns-root,syscall_abi/signalfd,userspace/syscall,syscall_abi/async,syscall_abi/udp,syscall_abi/nft
```

Repeat with `--arch=aarch64` for the generic ABI. The i386 and legacy
x86_64 cases only run in the x86_64 image. NARF's kernel tests call the
dispatchers with test contexts. Real userspace entry and return still
need guest tests.

* [Linux fs/open.c](https://github.com/torvalds/linux/blob/v7.3/fs/open.c)
  checks flags before a directory fd, checks search permission before
  `CAP_SYS_CHROOT`, and leaves cwd alone. Linux 7.3.9 in QEMU also accepted a
  renamed `O_PATH` directory with nonzero upper register halves.
  An unlinked directory worked on Linux, as did `FD_FAILFS_ROOT` with a
  subsequent lookup returning `EOPNOTSUPP`. NARF still needs a matching
  host path and mount, and has no failfs. See userspace §3.
* [Linux fs/namei.c](https://github.com/torvalds/linux/blob/v7.3/fs/namei.c)
  checks the task root at every `..` step. With cwd at the namespace root,
  a marker at `/mark` and a subsequent `chroot("/sub")`, Linux 7.3.9
  found `../mark` but returned `ENOENT` for `sub/../../../mark`. The
  second walk had reached the task root before its first `..`.
* [Linux fs/signalfd.c](https://github.com/torvalds/linux/blob/v7.3/fs/signalfd.c)
  distinguishes three-argument `signalfd` from `signalfd4`. Linux 7.3.9
  accepted x86_64 number 282 with garbage flags in register four and
  rejected 289 with those flags. With a null mask, an incorrect size
  gave `EINVAL`, while the correct size and bad flags gave `EFAULT`.
  With a valid mask, fd -2 gave `EBADF`.
* Linux checks routing before broadcast permission for
  [connect](https://github.com/torvalds/linux/blob/v7.3/net/ipv4/datagram.c#L49-L59)
  and [sendto](https://github.com/torvalds/linux/blob/v7.3/net/ipv4/udp.c#L1431-L1442).
  With only loopback up, Linux 7.3.9 returned `ENETUNREACH` for a UDP
  connect to `255.255.255.255` with `SO_BROADCAST`. Binding to `lo`
  first made it succeed. The delivery tests supply missing interfaces
  for the duration of the test so they can exercise the packet filters.

Track ioctl commands, socket options, procfs and sysfs contents, device
driver behavior and boot separately. None is counted by this inventory.
