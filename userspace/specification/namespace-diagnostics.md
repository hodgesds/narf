# Selected namespace failure diagnostics

<!-- Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
     fs/namespace.c::do_loopback, fs/stat.c::vfs_statx, fs/namei.c::path_openat.
     systemd reference: 4fb9fbd68af678936a737e45827cf9a336c01709,
     src/core/exec-invoke.c and namespace.c. This trace is NARF diagnostic
     policy; it does not copy Linux code or alter filesystem behavior. -->

## 1. Purpose & scope

Identify the syscall stage returning ENOENT during service mount namespace
assembly, including pressure-file opens and stat probes previously suppressed
as ordinary missing-file probes.

## 2. Assumptions

The image includes `syscall-trace`; tracing is explicitly enabled with the
existing comm selector and errors-only mode. Normal and counts-only desktop
boots do not execute these diagnostic path decoders.

## 3. Public interface

The normal production image leaves this feature disabled. For a later explicit
diagnostic image that includes `syscall-trace`, use the existing boot arguments:

```text
trace_comm=polkitd,systemd-executo trace_errors_only
```

In that selected mode, actual ENOENT returns from mount, umount2, move_mount,
mount_setattr, open_tree, open_tree_attr, fspick, pivot_root and chroot are
reported. Open/openat/openat2 and stat/lstat/statx/newfstatat are reported only
when the final pathname component is exactly `memory.pressure`; empty-path
stat probes use the retained descriptor name for selection.

The ordinary `SYSR` line is followed by `NSENOENT`, with operation/stage label,
raw pathname, signed dirfd, retained dirfd base, effective anchored name, host
lookup spelling and any `/proc/self/fd/N` target. Move-mount reports both source
and target. The stage identifies the syscall family, not an assumed failing
internal function. Host spelling is diagnostic context; a proc-fd inode uses
the separately reported retained name rather than the literal procfs spelling.

## 4. Invariants

This extends an existing enabled trace mode only. No diagnostic path copies,
allocations or output are added to normal syscalls or counts-only tracing.
Unrelated ENOENT probes remain suppressed. No argv, environment, file contents,
mount option buffers or fsconfig values are decoded. Syscall return values and
filesystem behavior are unchanged. A diagnostic is evidence of the failing
operation, not proof of the underlying compatibility defect.

## 5. Architecture notes

The helper decodes Linux signed 32-bit dirfds from the syscall argument and
uses the existing namespace/cwd/chroot anchoring helpers. No device access is
performed. The immediate bring-up capture targets x86_64.

## 6. Dependencies

Existing userspace syscall trace, descriptor names and path anchoring helpers.

## 7. Stage assignment

Stage 5 native desktop bring-up diagnostics.

## 8. Open questions

The captured Polkit `memory.pressure` namespace ENOENT remains unexplained
until this trace identifies its actual failing operation. Earlier file-bind
and FD-statx repairs are not claimed to have established that cause.
