# criu-image — CRIU image parser + slice-1 restore (#4054/#4157)

Userspace-side parser for a pinned subset of the CRIU checkpoint image
format: framing/magics, `inventory` / `pstree` / `fdinfo` decode,
`inet_sk_entry` head decode, `mm`/`core` decode + validation,
`pagemap`/`pages` decode with a validated population plan, the
mapped-file plan (reg-files/ghost decode, shared-mapping identity,
file-private COW vs file-shared write-through population), the
socket plan (listening TCP / bound UDP / bound+listening unix;
connected TCP, unix, and UDP refused by name), the slice-1 restore
plan gate, the wiring of the mapped-file and socket plans into
that plan (open mapped files before mapping, create sockets after
population, fd collisions and shared-group consistency
revalidated), the all-or-nothing executor core (backend seam),
mapped-file execution against a real OS binding (`mapped_exec`:
one open per shared identity, size/mode/build-id identity
verification before mapping, ghost materialisation unlinked —
never a path reopen — file-private COW overlay vs file-shared
write-through + sync population, final recorded prot, unwind on
any failure; Linux-ABI raw-syscall backend, host-executed tests),
socket execution the same way (`socket_exec`: create at the exact
fd with recorded NONBLOCK/CLOEXEC, IPV6_V6ONLY before bind, bind +
getsockname verification against the recorded endpoint, listen,
recorded shutdown, reverse unwind unlinking only pathnames this
restore bound), the production executor backend (`production`:
fork a stopped child, drive it step-by-step over a control pipe —
stdio install, mapped-file open/map/populate phases, per-socket
create, signal/task-state install — then a two-page restorer blob
(frame + FPU state RW, trampoline + stub RX) that sets FS/GS base,
closes unrestored fds and `rt_sigreturn`s into the checkpointed
RIP; any failure unwinds in the child and the executor kills and
reaps it, no partial tree), a synthetic fixture generator
(`synthetic`: pinned-subset image set for a single static process
that prints its state digest on resume, decoded through the real
parsers/planners; tampered/XSAVE-too-wide/cred-escalation variants
refuse before any child exists), and the restore refusal policy
(GPU/device fds, io_uring rings, BPF maps, and connected TCP refuse
with the fd named; io_uring/BPF support is not scoped).

Decisions follow the #4054 leans: CRIU-compatible subset
(`img_version` v1.1 only, refuse-unknown), restorer in userspace,
restore-first. Slice-1 restore executes and resumes for real
against the synthetic fixture; a real `criu dump` fixture set is a
follow-on validation, not claimed. Named slice-1 limits refuse
before the fork rather than approximating: restored VMAs
overlapping the restorer's own mappings, vdso/vvar auxv entries,
usable `set_thread_area` descriptors, scheduler state, and XSAVE
components without supplied CPU placement. Format constants are
transcribed from upstream CRIU `magic.h` / `images/*.proto` — see
`src/lib.rs` header.
