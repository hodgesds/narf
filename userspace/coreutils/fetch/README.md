# userspace/coreutils/fetch — fetch

`fetch http://A.B.C.D[:port]/path` downloads a file over plain
HTTP to stdout (#1759), so the desktop can fetch a package. It is
a userspace client over ordinary sockets (`narf-libc`
socket/connect/send/recv) — no in-kernel fetch engine.

Chunked and close-delimited bodies are handled; a non-2xx status
fails without writing the body. Hostnames are refused (no
userspace resolver yet — `getaddrinfo` reports `EAI_NONAME`) and
`https://` is refused by name (no userspace TLS stack yet)
rather than silently downgraded. Both are #1759 remainders.
