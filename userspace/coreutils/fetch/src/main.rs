// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NARF coreutil: fetch (#1759)
//!
//! `fetch http://A.B.C.D[:port]/path` — download a file over plain
//! HTTP to stdout, so the desktop can fetch a package. This is a
//! userspace client over ordinary sockets: no in-kernel fetch
//! engine (that design was rejected; fetch is a userspace tool).
//!
//! Scope, honestly: IPv4-literal hosts only (`narf-libc`
//! `getaddrinfo` has no resolver yet, so a hostname cannot be
//! resolved from userspace today) and plain HTTP only (no
//! userspace TLS stack exists; `https://` is refused by name
//! rather than silently downgraded). Both are remainders on
//! #1759. Chunked and close-delimited bodies are both handled;
//! non-2xx status fails without writing the body.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use narf_libc as libc;

unsafe fn write_all(fd: i32, bytes: &[u8]) {
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: bytes is a valid slice.
        let n = unsafe {
            libc::posix_write(fd, bytes.as_ptr().add(written) as *const _, bytes.len() - written)
        };
        if n <= 0 {
            break;
        }
        written += n as usize;
    }
}

fn fail(msg: &[u8]) -> i32 {
    // SAFETY: static byte strings.
    unsafe { write_all(2, msg) };
    1
}

/// Buffered socket reader: header parsing is byte-wise, body
/// streaming is bulk; one refill buffer serves both.
struct Reader {
    fd: i32,
    buf: [u8; 4096],
    pos: usize,
    len: usize,
}

impl Reader {
    fn refill(&mut self) -> bool {
        if self.pos < self.len {
            return true;
        }
        // SAFETY: buf is writable for buf.len() bytes.
        let n = unsafe {
            libc::recv(
                self.fd,
                self.buf.as_mut_ptr() as *mut core::ffi::c_void,
                self.buf.len(),
                0,
            )
        };
        if n <= 0 {
            return false;
        }
        self.pos = 0;
        self.len = n as usize;
        true
    }

    fn byte(&mut self) -> Option<u8> {
        if !self.refill() {
            return None;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Some(b)
    }

    /// Copy up to `want` body bytes to stdout; returns bytes copied
    /// (0 at EOF).
    fn copy_to_stdout(&mut self, want: usize) -> usize {
        if want == 0 || !self.refill() {
            return 0;
        }
        let n = want.min(self.len - self.pos);
        // SAFETY: slice of the refill buffer.
        unsafe { write_all(1, &self.buf[self.pos..self.pos + n]) };
        self.pos += n;
        n
    }
}

fn parse_ipv4(host: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut part = 0usize;
    let mut value: u32 = 0;
    let mut digits = 0usize;
    for &b in host.iter().chain(core::iter::once(&b'.')) {
        if b == b'.' {
            if digits == 0 || value > 255 || part >= 4 {
                return None;
            }
            out[part] = value as u8;
            part += 1;
            value = 0;
            digits = 0;
        } else if b.is_ascii_digit() {
            value = value * 10 + u32::from(b - b'0');
            digits += 1;
            if digits > 3 {
                return None;
            }
        } else {
            return None;
        }
    }
    (part == 4).then_some(out)
}

fn parse_port(text: &[u8]) -> Option<u16> {
    if text.is_empty() || text.len() > 5 {
        return None;
    }
    let mut value: u32 = 0;
    for &b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(b - b'0');
    }
    (1..=65535).contains(&value).then_some(value as u16)
}

/// Read one CRLF-terminated line (without the CRLF) into `out`.
/// Returns the line length, or None on EOF/overflow.
fn read_line(reader: &mut Reader, out: &mut [u8]) -> Option<usize> {
    let mut n = 0usize;
    loop {
        let b = reader.byte()?;
        if b == b'\n' {
            if n > 0 && out[n - 1] == b'\r' {
                n -= 1;
            }
            return Some(n);
        }
        if n >= out.len() {
            return None;
        }
        out[n] = b;
        n += 1;
    }
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| {
            w.iter()
                .zip(needle)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
}

fn fetch(url: &[u8]) -> i32 {
    if url.starts_with(b"https://") {
        return fail(b"fetch: https needs a userspace TLS stack (not yet); refusing\n");
    }
    let Some(rest) = url.strip_prefix(b"http://") else {
        return fail(b"fetch: only http:// URLs are supported\n");
    };
    let (authority, path) = match rest.iter().position(|&b| b == b'/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, &b"/"[..]),
    };
    let (host, port) = match authority.iter().position(|&b| b == b':') {
        Some(i) => {
            let Some(port) = parse_port(&authority[i + 1..]) else {
                return fail(b"fetch: bad port\n");
            };
            (&authority[..i], port)
        }
        None => (authority, 80),
    };
    let Some(ip) = parse_ipv4(host) else {
        return fail(b"fetch: host must be an IPv4 literal (no userspace resolver yet)\n");
    };

    // SAFETY: plain socket calls on values built above.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return fail(b"fetch: socket failed\n");
    }
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        // SAFETY: pure byte swap.
        sin_port: unsafe { libc::htons(port) },
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: addr is a live sockaddr_in of the stated length.
    let rc = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_in>() as u32,
        )
    };
    if rc != 0 {
        // SAFETY: fd from socket above.
        unsafe { libc::posix_close(fd) };
        return fail(b"fetch: connect failed\n");
    }

    // Request: GET <path> HTTP/1.1, Host, Connection: close.
    let mut request = [0u8; 1024];
    let mut n = 0usize;
    let mut push = |bytes: &[u8], request: &mut [u8], n: &mut usize| -> bool {
        if *n + bytes.len() > request.len() {
            return false;
        }
        request[*n..*n + bytes.len()].copy_from_slice(bytes);
        *n += bytes.len();
        true
    };
    let ok = push(b"GET ", &mut request, &mut n)
        && push(path, &mut request, &mut n)
        && push(b" HTTP/1.1\r\nHost: ", &mut request, &mut n)
        && push(authority, &mut request, &mut n)
        && push(b"\r\nConnection: close\r\n\r\n", &mut request, &mut n);
    if !ok {
        // SAFETY: fd from socket above.
        unsafe { libc::posix_close(fd) };
        return fail(b"fetch: URL too long\n");
    }
    let mut sent = 0usize;
    while sent < n {
        // SAFETY: request[..n] is readable.
        let m = unsafe {
            libc::send(
                fd,
                request[sent..n].as_ptr() as *const core::ffi::c_void,
                n - sent,
                0,
            )
        };
        if m <= 0 {
            // SAFETY: fd from socket above.
            unsafe { libc::posix_close(fd) };
            return fail(b"fetch: send failed\n");
        }
        sent += m as usize;
    }

    let mut reader = Reader {
        fd,
        buf: [0; 4096],
        pos: 0,
        len: 0,
    };
    // Status line: HTTP/1.x NNN ...
    let mut line = [0u8; 512];
    let Some(status_len) = read_line(&mut reader, &mut line) else {
        // SAFETY: fd from socket above.
        unsafe { libc::posix_close(fd) };
        return fail(b"fetch: no response\n");
    };
    let status = &line[..status_len];
    let code = if status.len() >= 12 && status.starts_with(b"HTTP/") {
        let digits = &status[9..12];
        if digits.iter().all(|b| b.is_ascii_digit()) {
            digits.iter().fold(0u32, |a, b| a * 10 + u32::from(b - b'0'))
        } else {
            0
        }
    } else {
        0
    };
    // Headers until the empty line; note chunked encoding.
    let mut chunked = false;
    loop {
        let Some(len) = read_line(&mut reader, &mut line) else {
            // SAFETY: fd from socket above.
            unsafe { libc::posix_close(fd) };
            return fail(b"fetch: truncated headers\n");
        };
        if len == 0 {
            break;
        }
        if contains_ci(&line[..len], b"transfer-encoding:")
            && contains_ci(&line[..len], b"chunked")
        {
            chunked = true;
        }
    }
    if !(200..300).contains(&code) {
        // SAFETY: fd from socket above.
        unsafe { libc::posix_close(fd) };
        return fail(b"fetch: non-2xx HTTP status\n");
    }

    let mut rc = 0;
    if chunked {
        loop {
            let Some(len) = read_line(&mut reader, &mut line) else {
                rc = fail(b"fetch: truncated chunk\n");
                break;
            };
            // Chunk size is hex, optionally followed by extensions.
            let mut size: usize = 0;
            let mut any = false;
            for &b in &line[..len] {
                let digit = match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    b'A'..=b'F' => b - b'A' + 10,
                    b';' => break,
                    _ => {
                        rc = fail(b"fetch: bad chunk size\n");
                        break;
                    }
                };
                size = size * 16 + usize::from(digit);
                any = true;
            }
            if rc != 0 || !any {
                if rc == 0 {
                    rc = fail(b"fetch: bad chunk size\n");
                }
                break;
            }
            if size == 0 {
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                let copied = reader.copy_to_stdout(remaining);
                if copied == 0 {
                    rc = fail(b"fetch: truncated chunk body\n");
                    break;
                }
                remaining -= copied;
            }
            if rc != 0 {
                break;
            }
            // Chunk trailing CRLF.
            let mut crlf = [0u8; 8];
            if read_line(&mut reader, &mut crlf).is_none() {
                rc = fail(b"fetch: truncated chunk\n");
                break;
            }
        }
    } else {
        // Close-delimited (Connection: close) body.
        while reader.copy_to_stdout(usize::MAX) > 0 {}
    }
    // SAFETY: fd from socket above.
    unsafe { libc::posix_close(fd) };
    rc
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)] // argv is kernel-provided; entry signature is fixed
pub extern "C" fn main(argc: i32, argv: *const *const u8, _envp: *const *const u8) -> i32 {
    if argc != 2 {
        return fail(b"usage: fetch http://A.B.C.D[:port]/path\n");
    }
    // SAFETY: argc == 2, so argv[1] is a NUL-terminated string.
    let arg = unsafe { *argv.offset(1) };
    if arg.is_null() {
        return fail(b"usage: fetch http://A.B.C.D[:port]/path\n");
    }
    let mut len = 0usize;
    // SAFETY: NUL-terminated per the entry contract.
    while unsafe { *arg.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: arg[..len] is the argument bytes.
    let url = unsafe { core::slice::from_raw_parts(arg, len) };
    fetch(url)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
