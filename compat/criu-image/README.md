# criu-image — CRIU image parser (slice 0, #4054)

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
restore bound), and the restore refusal policy (GPU/device fds, io_uring rings,
BPF maps, and connected TCP refuse with the fd named;
io_uring/BPF support is not scoped).

Decisions follow the #4054 leans: CRIU-compatible subset
(`img_version` v1.1 only, refuse-unknown), restorer in userspace,
restore-first. Mapped files and sockets execute for real; fork/stdio/signals/
resume integration and a real `criu dump` fixture resume remain
#4157. Format constants are transcribed from upstream
CRIU `magic.h` / `images/*.proto` — see `src/lib.rs` header.
