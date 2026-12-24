// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! tracefs `dynamic_events` kprobe/uprobe definitions (#4099).
//!
//! The tracefs events registry projection landed; the kprobe and
//! uprobe PMUs behind `perf probe` still need their definition
//! language: `p[:[GROUP/]EVENT] [MOD:]SYMBOL[+OFFSET] [FETCHARGS]`
//! for kprobes, `r...` for kretprobes, and the uprobe form
//! `p[:[GROUP/]EVENT] PATH:OFFSET`. This module parses and
//! validates one definition line the way Linux
//! `kernel/trace/trace_kprobe.c` / `trace_uprobe.c` do, refusing
//! bad names, negative offsets, and missing targets. The PMU
//! registration, probe placement, and the capability model
//! (paranoid enforcement) remain the #4099 remainder.

use alloc::string::String;
use alloc::vec::Vec;

/// Which probe a definition creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    /// `p`: kprobe/uprobe entry.
    Entry,
    /// `r`: kretprobe/uretprobe return.
    Return,
}

/// One parsed dynamic-event definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Definition {
    /// Entry or return probe.
    pub kind: ProbeKind,
    /// Event group (default `kprobes`/`uprobes` in Linux; here
    /// the explicit group, or empty for the default).
    pub group: String,
    /// Event name.
    pub event: String,
    /// Target: symbol (kprobe) or file path (uprobe).
    pub target: String,
    /// Byte offset into the target.
    pub offset: u64,
    /// Fetch-argument tokens, verbatim for the fetch layer.
    pub fetch_args: Vec<String>,
}

/// Why a definition was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Line does not start with `p`/`r` probe syntax.
    BadKind,
    /// Event/group name has illegal characters.
    BadName,
    /// No target symbol/path.
    MissingTarget,
    /// Offset is not a non-negative number.
    BadOffset,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

fn parse_offset(text: &str) -> Option<u64> {
    if let Some(hex) = text.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

/// Parse one `dynamic_events` line. `uprobe` selects the
/// `PATH:OFFSET` target form; otherwise the target is
/// `[MOD:]SYMBOL[+OFFSET]`.
pub fn parse_definition(line: &str, uprobe: bool) -> Result<Definition, ParseError> {
    let line = line.trim();
    let mut parts = line.split_whitespace();
    let head = parts.next().ok_or(ParseError::BadKind)?;
    let (kind, rest) = match head.strip_prefix('p') {
        Some(rest) => (ProbeKind::Entry, rest),
        None => match head.strip_prefix('r') {
            Some(rest) => (ProbeKind::Return, rest),
            None => return Err(ParseError::BadKind),
        },
    };
    let (group, event) = if rest.is_empty() {
        (String::new(), String::new())
    } else if let Some(named) = rest.strip_prefix(':') {
        match named.split_once('/') {
            Some((g, e)) => (String::from(g), String::from(e)),
            None => (String::new(), String::from(named)),
        }
    } else {
        return Err(ParseError::BadKind);
    };
    if (!group.is_empty() && !valid_name(&group)) || (!event.is_empty() && !valid_name(&event)) {
        return Err(ParseError::BadName);
    }
    let target_token = parts.next().ok_or(ParseError::MissingTarget)?;
    let (target, offset) = if uprobe {
        let (path, off) = target_token
            .rsplit_once(':')
            .ok_or(ParseError::MissingTarget)?;
        if path.is_empty() {
            return Err(ParseError::MissingTarget);
        }
        (
            String::from(path),
            parse_offset(off).ok_or(ParseError::BadOffset)?,
        )
    } else {
        match target_token.split_once('+') {
            Some((sym, off)) => (
                String::from(sym),
                parse_offset(off).ok_or(ParseError::BadOffset)?,
            ),
            None => (String::from(target_token), 0),
        }
    };
    if target.is_empty() {
        return Err(ParseError::MissingTarget);
    }
    let fetch_args = parts.map(String::from).collect();
    Ok(Definition {
        kind,
        group,
        event,
        target,
        offset,
        fetch_args,
    })
}

/// Render a definition back to its canonical line form.
pub fn render_definition(def: &Definition, uprobe: bool) -> String {
    let kind = match def.kind {
        ProbeKind::Entry => 'p',
        ProbeKind::Return => 'r',
    };
    let mut out = String::new();
    out.push(kind);
    if !def.event.is_empty() {
        out.push(':');
        if !def.group.is_empty() {
            out.push_str(&def.group);
            out.push('/');
        }
        out.push_str(&def.event);
    }
    out.push(' ');
    out.push_str(&def.target);
    if uprobe {
        out.push_str(&alloc::format!(":{}", def.offset));
    } else if def.offset != 0 {
        out.push_str(&alloc::format!("+{}", def.offset));
    }
    for arg in &def.fetch_args {
        out.push(' ');
        out.push_str(arg);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kprobe_forms() {
        let d =
            parse_definition("p:mygroup/my_event do_sys_open+0x10 arg1=%di", false).expect("valid");
        assert_eq!(d.kind, ProbeKind::Entry);
        assert_eq!(d.group, "mygroup");
        assert_eq!(d.event, "my_event");
        assert_eq!(d.target, "do_sys_open");
        assert_eq!(d.offset, 0x10);
        assert_eq!(d.fetch_args, ["arg1=%di"]);
        let d = parse_definition("r vfs_read", false).expect("valid");
        assert_eq!(d.kind, ProbeKind::Return);
        assert_eq!(d.offset, 0);
        assert_eq!(render_definition(&d, false), "r vfs_read");
    }

    #[test]
    fn uprobe_form() {
        let d = parse_definition("p:libc/puts /lib/libc.so.6:0x1234", true).expect("valid");
        assert_eq!(d.target, "/lib/libc.so.6");
        assert_eq!(d.offset, 0x1234);
    }

    #[test]
    fn refusals() {
        assert_eq!(parse_definition("x foo", false), Err(ParseError::BadKind));
        assert_eq!(
            parse_definition("p:bad!name foo", false),
            Err(ParseError::BadName)
        );
        assert_eq!(parse_definition("p", false), Err(ParseError::MissingTarget));
        assert_eq!(
            parse_definition("p foo+-4", false),
            Err(ParseError::BadOffset)
        );
        assert_eq!(
            parse_definition("p /bin/ls", true),
            Err(ParseError::MissingTarget)
        );
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_dynamic_events() -> TestResult {
        match parse_definition("p:g/e sym+16", false) {
            Ok(d) if d.offset == 16 && d.event == "e" => TestResult::Pass,
            _ => TestResult::Fail("dynamic_events parse wrong"),
        }
    }
    kernel_test_in!("filesystem/tracefs", smoke_dynamic_events);
}
