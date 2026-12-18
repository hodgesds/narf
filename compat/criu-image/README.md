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
revalidated), the all-or-nothing executor core
(backend seam; production OS seams are the next sub-slice), and
the restore refusal policy (GPU/device fds, io_uring rings, BPF maps, and connected TCP refuse
with the fd named; io_uring/BPF support is not scoped).

Decisions follow the #4054 leans: CRIU-compatible subset
(`img_version` v1.1 only, refuse-unknown), restorer in userspace,
restore-first. This crate restores nothing; slice 1 (single static
process) builds on it. Format constants are transcribed from upstream
CRIU `magic.h` / `images/*.proto` — see `src/lib.rs` header.
