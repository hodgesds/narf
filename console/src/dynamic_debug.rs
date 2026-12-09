// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dynamic debug: per-callsite toggleable debug prints, after Linux 7.4-rc6
//! `lib/dynamic_debug.c` and `include/linux/dynamic_debug.h`.
//!
//! [`pr_debug!`](crate::pr_debug) and [`dev_dbg!`](crate::dev_dbg) place a
//! static [`Callsite`] descriptor — module, source file, function, line,
//! format and optional class — in the `narf.dyndbg` link section (Linux
//! `__dyndbg`), whose bounds the linker script exports as
//! `__narf_dyndbg_start`/`__narf_dyndbg_end`. Every callsite of the image is
//! therefore known from boot, executed or not. A site prints only while its
//! `p` flag is set; the check is one relaxed atomic load (Linux's static
//! key without code patching).
//!
//! The control interface is Linux's: [`exec_queries`] runs
//! `ddebug_exec_queries` (`file`, `func`, `line`, `module`, `format`,
//! `class` match-specs, then `[+-=]` and the flags `p m f s l t d _`), and
//! [`control_text`] renders `ddebug_proc_show`'s table. The filesystem
//! crate puts it at `/sys/kernel/debug/dynamic_debug/control` and
//! `/proc/dynamic_debug/control`, and applies `dyndbg=` /
//! `<module>.dyndbg=` from the command line ([`apply_boot_params`]).
//!
//! A NARF module is a crate: a site's module name is the first segment of
//! its `module_path!()` (`narf_net`, `narf_drivers_platform`). File names
//! are the workspace-relative paths `file!()` gives (Linux's
//! `trim_prefix`ed source-root paths). The function is the enclosing
//! function's name, resolved from the type name of an item nested in it.

extern crate alloc;

use alloc::string::String;
use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

/// `_DPRINTK_FLAGS_PRINT`: print the message.
pub const FLAG_PRINT: u8 = 1 << 0;
/// `_DPRINTK_FLAGS_INCL_MODNAME`.
pub const FLAG_MODNAME: u8 = 1 << 1;
/// `_DPRINTK_FLAGS_INCL_FUNCNAME`.
pub const FLAG_FUNCNAME: u8 = 1 << 2;
/// `_DPRINTK_FLAGS_INCL_LINENO`.
pub const FLAG_LINENO: u8 = 1 << 3;
/// `_DPRINTK_FLAGS_INCL_TID`.
pub const FLAG_TID: u8 = 1 << 4;
/// `_DPRINTK_FLAGS_INCL_SOURCENAME`.
pub const FLAG_SOURCENAME: u8 = 1 << 5;
/// `_DPRINTK_FLAGS_INCL_STACK`. LINUX-GAP: stored and shown like Linux,
/// but NARF has no `dump_stack()` to follow the message with.
pub const FLAG_STACK: u8 = 1 << 6;
/// `_DPRINTK_FLAGS_INCL_ANY`.
const FLAG_INCL_ANY: u8 =
    FLAG_MODNAME | FLAG_FUNCNAME | FLAG_LINENO | FLAG_TID | FLAG_SOURCENAME | FLAG_STACK;

/// `opt_array`: each flag and its character, in Linux's order.
const OPT_ARRAY: [(u8, u8); 8] = [
    (FLAG_PRINT, b'p'),
    (FLAG_MODNAME, b'm'),
    (FLAG_FUNCNAME, b'f'),
    (FLAG_SOURCENAME, b's'),
    (FLAG_LINENO, b'l'),
    (FLAG_TID, b't'),
    (FLAG_STACK, b'd'),
    (0, b'_'),
];

/// One debug-print callsite (`struct _ddebug`). Made by the macros; the
/// flags live in a writable static the descriptor points at, so the
/// descriptor itself can sit in read-only data.
#[derive(Debug)]
pub struct Callsite {
    /// `module_path!()` of the site.
    pub module_path: &'static str,
    /// `file!()`.
    pub file: &'static str,
    /// `line!()`.
    pub line: u32,
    /// The format string, with the newline the message ends in.
    pub format: &'static str,
    /// The site's class name (`class_id` of a class map), if any.
    pub class: Option<&'static str>,
    /// The enclosing function's name.
    pub function: fn() -> &'static str,
    /// The site's `_DPRINTK_FLAGS_*`.
    pub flags: &'static AtomicU8,
}

impl Callsite {
    /// Whether the site prints (`DYNAMIC_DEBUG_BRANCH`).
    #[inline]
    pub fn enabled(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & FLAG_PRINT != 0
    }

    /// The module (crate) name: `module_path`'s first segment.
    pub fn module(&self) -> &'static str {
        self.module_path
            .split_once("::")
            .map_or(self.module_path, |(krate, _)| krate)
    }

    /// The enclosing function's name.
    pub fn function_name(&self) -> &'static str {
        (self.function)()
    }

    /// The site's flags.
    pub fn flags(&self) -> u8 {
        self.flags.load(Ordering::Relaxed)
    }
}

/// The function name in the type name of `f`, an item the callsite macro
/// nests in a helper function inside the enclosing function:
/// `<path>::<function>[::{{closure}}...]::__narf_dyndbg_fn::f`.
pub fn function_from_type_name(name: &'static str) -> &'static str {
    let mut path = name.strip_suffix("::__narf_dyndbg_fn::f").unwrap_or(name);
    while let Some(outer) = path.strip_suffix("::{{closure}}") {
        path = outer;
    }
    path.rsplit("::").next().unwrap_or(path)
}

// ── the callsite table ──────────────────────────────────────────────

#[cfg(target_os = "none")]
extern "Rust" {
    static __narf_dyndbg_start: Callsite;
    static __narf_dyndbg_end: Callsite;
}

/// Every callsite of the image, in link order (`__start___dyndbg` ..
/// `__stop___dyndbg`).
pub fn callsites() -> &'static [Callsite] {
    #[cfg(target_os = "none")]
    {
        // SAFETY: the linker script brackets the `narf.dyndbg` output
        // section with these symbols; the callsite macro is the section's
        // only writer, and every element is a `Callsite` laid out back to
        // back (the section is 8-aligned and the struct's size a multiple
        // of its 8-byte alignment).
        let (start, end) = unsafe {
            (
                &__narf_dyndbg_start as *const Callsite,
                &__narf_dyndbg_end as *const Callsite,
            )
        };
        let len = (end as usize - start as usize) / core::mem::size_of::<Callsite>();
        // SAFETY: `start` and `len` derive from the linker symbols above.
        unsafe { core::slice::from_raw_parts(start, len) }
    }
    #[cfg(not(target_os = "none"))]
    {
        &[]
    }
}

// ── control-file text ───────────────────────────────────────────────

/// `ddebug_describe_flags`: the flag characters in `opt_array` order,
/// `_` for none.
pub fn describe_flags(flags: u8) -> String {
    let mut s = String::new();
    for (flag, c) in OPT_ARRAY {
        if flags & flag != 0 {
            s.push(c as char);
        }
    }
    if s.is_empty() {
        s.push('_');
    }
    s
}

/// `seq_escape_str(m, fmt, ESCAPE_SPACE, "\t\r\n\"")`: tab, CR and LF as
/// `\t` `\r` `\n`; everything else (the `"` included: it is not a space)
/// as is.
fn escape_format(format: &str, out: &mut String) {
    for c in format.chars() {
        match c {
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

/// `ddebug_proc_show`'s header line.
pub const CONTROL_HEADER: &str = "# filename:lineno [module]function flags format\n";

/// One `ddebug_proc_show` line.
pub fn control_line(site: &Callsite, out: &mut String) {
    let _ = write!(
        out,
        "{}:{} [{}]{} ={} \"",
        site.file,
        site.line,
        site.module(),
        site.function_name(),
        describe_flags(site.flags())
    );
    escape_format(site.format, out);
    out.push('"');
    if let Some(class) = site.class {
        let _ = write!(out, " class:{class}");
    }
    out.push('\n');
}

/// The whole control file: the header, then every callsite.
pub fn control_text() -> String {
    let mut out = String::from(CONTROL_HEADER);
    for site in callsites() {
        control_line(site, &mut out);
    }
    out
}

// ── queries ─────────────────────────────────────────────────────────

/// Why a query failed (all `-EINVAL` in Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// Unclosed quote, a parse error after a word, or more than 9 words.
    Tokenize,
    /// `[+-=]` missing or an unknown flag character.
    Flags,
    /// Odd match-spec words, an unknown keyword, a match-spec given twice,
    /// or a bad line number or range.
    Query,
}

/// `struct ddebug_query`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Query {
    filename: Option<String>,
    module: Option<String>,
    function: Option<String>,
    format: Option<String>,
    class: Option<String>,
    first_lineno: u32,
    last_lineno: u32,
}

/// `struct flag_settings`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FlagSettings {
    flags: u8,
    mask: u8,
}

/// `MAXWORDS`.
const MAXWORDS: usize = 9;

/// `ddebug_tokenize`: space-separated words, `"` or `'` quoting without
/// nesting or escapes, `#` starting a comment.
fn tokenize(buf: &str) -> Result<alloc::vec::Vec<&str>, QueryError> {
    let mut words = alloc::vec::Vec::new();
    let mut rest = buf;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let Some(first) = rest.chars().next() else {
            break;
        };
        if first == '#' {
            break;
        }
        let (word, after) = if first == '"' || first == '\'' {
            let body = &rest[1..];
            let end = body.find(first).ok_or(QueryError::Tokenize)?;
            (&body[..end], &body[end + 1..])
        } else {
            let end = rest
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(rest.len());
            (&rest[..end], &rest[end..])
        };
        if words.len() == MAXWORDS {
            return Err(QueryError::Tokenize);
        }
        words.push(word);
        rest = after;
    }
    Ok(words)
}

/// `ddebug_parse_flags`: `[+-=]` then flag characters.
fn parse_flags(word: &str) -> Result<FlagSettings, QueryError> {
    let bytes = word.as_bytes();
    let op = *bytes.first().ok_or(QueryError::Flags)?;
    if !matches!(op, b'+' | b'-' | b'=') {
        return Err(QueryError::Flags);
    }
    let mut flags = 0u8;
    for &c in &bytes[1..] {
        let (flag, _) = OPT_ARRAY
            .iter()
            .rev()
            .find(|(_, o)| *o == c)
            .ok_or(QueryError::Flags)?;
        flags |= flag;
    }
    Ok(match op {
        b'=' => FlagSettings { flags, mask: 0 },
        b'+' => FlagSettings { flags, mask: !0 },
        _ => FlagSettings {
            flags: 0,
            mask: !flags,
        },
    })
}

/// `parse_lineno`: empty is 0 (don't care).
fn parse_lineno(s: &str) -> Result<u32, QueryError> {
    if s.is_empty() {
        return Ok(0);
    }
    s.parse::<u32>().map_err(|_| QueryError::Query)
}

/// `parse_linerange`: `N`, `N-M`, `N-` (to the end), `-M`.
fn parse_linerange(query: &mut Query, spec: &str) -> Result<(), QueryError> {
    if query.first_lineno != 0 || query.last_lineno != 0 {
        return Err(QueryError::Query);
    }
    match spec.split_once('-') {
        Some((first, last)) => {
            query.first_lineno = parse_lineno(first)?;
            query.last_lineno = parse_lineno(last)?;
            if query.last_lineno == 0 {
                query.last_lineno = u32::MAX;
            }
            if query.last_lineno < query.first_lineno {
                return Err(QueryError::Query);
            }
        }
        None => {
            query.first_lineno = parse_lineno(spec)?;
            query.last_lineno = query.first_lineno;
        }
    }
    Ok(())
}

/// `check_set`: a match-spec may be given once.
fn check_set(slot: &mut Option<String>, value: &str) -> Result<(), QueryError> {
    if slot.is_some() {
        return Err(QueryError::Query);
    }
    *slot = Some(String::from(value));
    Ok(())
}

/// `string_unescape_inplace(UNESCAPE_SPACE | UNESCAPE_OCTAL |
/// UNESCAPE_SPECIAL)` for a `format` match-spec.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = alloc::vec::Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let c = b[i + 1];
        let simple = match c {
            b'n' => Some(b'\n'),
            b't' => Some(b'\t'),
            b'r' => Some(b'\r'),
            b'v' => Some(0x0b),
            b'f' => Some(0x0c),
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'a' => Some(0x07),
            b'e' => Some(0x1b),
            _ => None,
        };
        if let Some(v) = simple {
            out.push(v);
            i += 2;
        } else if (b'0'..=b'7').contains(&c) {
            let mut v: u32 = 0;
            let mut j = i + 1;
            while j < b.len() && j < i + 4 && (b'0'..=b'7').contains(&b[j]) {
                v = v * 8 + u32::from(b[j] - b'0');
                j += 1;
            }
            out.push(v as u8);
            i = j;
        } else {
            out.push(b'\\');
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `ddebug_parse_query`.
fn parse_query(words: &[&str], modname: Option<&str>) -> Result<Query, QueryError> {
    if words.len() % 2 != 0 {
        return Err(QueryError::Query);
    }
    let mut query = Query::default();
    for pair in words.chunks(2) {
        let (keyword, arg) = (pair[0], pair[1]);
        match keyword {
            "func" => check_set(&mut query.function, arg)?,
            "file" => {
                // A `:<func>` or `:<line-range>` tail.
                let (file, tail) = match arg.split_once(':') {
                    Some((file, tail)) => (file, Some(tail)),
                    None => (arg, None),
                };
                check_set(&mut query.filename, file)?;
                if let Some(tail) = tail {
                    let first = tail.bytes().next();
                    if first.is_some_and(|c| c.is_ascii_alphabetic() || c == b'*' || c == b'?') {
                        check_set(&mut query.function, tail)?;
                    } else {
                        parse_linerange(&mut query, tail)?;
                    }
                }
            }
            "module" => check_set(&mut query.module, arg)?,
            "format" => check_set(&mut query.format, &unescape(arg))?,
            "line" => parse_linerange(&mut query, arg)?,
            "class" => check_set(&mut query.class, arg)?,
            _ => return Err(QueryError::Query),
        }
    }
    if query.module.is_none() {
        query.module = modname.map(String::from);
    }
    Ok(query)
}

/// `lib/parser.c::match_wildcard`: `*` any run, `?` any one character.
pub fn match_wildcard(pattern: &str, s: &str) -> bool {
    let (p, s) = (pattern.as_bytes(), s.as_bytes());
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut pat_mark, mut str_mark) = (false, 0usize, 0usize);
    while si < s.len() {
        match p.get(pi) {
            Some(b'?') => {
                si += 1;
                pi += 1;
            }
            Some(b'*') => {
                star = true;
                str_mark = si;
                pi += 1;
                if pi == p.len() {
                    return true;
                }
                pat_mark = pi;
            }
            Some(&c) if c == s[si] => {
                si += 1;
                pi += 1;
            }
            _ => {
                if !star {
                    return false;
                }
                str_mark += 1;
                si = str_mark;
                pi = pat_mark;
            }
        }
    }
    while p.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == p.len()
}

/// `kbasename`.
fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether `site` matches `query` (`ddebug_change`'s tests).
fn matches(site: &Callsite, query: &Query) -> bool {
    if query
        .module
        .as_deref()
        .is_some_and(|m| !match_wildcard(m, site.module()))
    {
        return false;
    }
    // A query without `class` only touches class-less sites; one with it
    // only that class's (Linux's class map lookup and `valid_class`).
    if query.class.as_deref() != site.class {
        return false;
    }
    if let Some(file) = query.filename.as_deref() {
        if !match_wildcard(file, site.file) && !match_wildcard(file, basename(site.file)) {
            return false;
        }
    }
    if query
        .function
        .as_deref()
        .is_some_and(|f| !match_wildcard(f, site.function_name()))
    {
        return false;
    }
    if let Some(format) = query.format.as_deref() {
        let hit = match format.strip_prefix('^') {
            Some(anchored) => site.format.starts_with(anchored),
            None => site.format.contains(format),
        };
        if !hit {
            return false;
        }
    }
    if query.first_lineno != 0 && site.line < query.first_lineno {
        return false;
    }
    if query.last_lineno != 0 && site.line > query.last_lineno {
        return false;
    }
    true
}

/// Serializes flag changes (Linux `ddebug_lock`).
static CHANGE_LOCK: narf_lib::sync::IrqSafeSpinLock<()> = narf_lib::sync::IrqSafeSpinLock::new(());

/// `ddebug_exec_query` over `sites`: the sites matched.
fn exec_query_on(
    sites: &[Callsite],
    text: &str,
    modname: Option<&str>,
) -> Result<usize, QueryError> {
    let words = tokenize(text)?;
    let (flags_word, specs) = words.split_last().ok_or(QueryError::Tokenize)?;
    let settings = parse_flags(flags_word)?;
    let query = parse_query(specs, modname)?;
    // `ddebug_lock`: one query's read-modify-write of the flags at a time.
    let _changing = CHANGE_LOCK.lock();
    let mut found = 0;
    for site in sites.iter().filter(|s| matches(s, &query)) {
        found += 1;
        let old = site.flags();
        let new = (old & settings.mask) | settings.flags;
        if new != old {
            site.flags.store(new, Ordering::Relaxed);
        }
    }
    Ok(found)
}

/// `ddebug_exec_queries` over `sites`: `;`- or newline-separated queries,
/// each applied even when an earlier one fails; the last error, else the
/// number of sites matched.
pub fn exec_queries_on(
    sites: &[Callsite],
    text: &str,
    modname: Option<&str>,
) -> Result<usize, QueryError> {
    let mut found = 0;
    let mut error = None;
    for query in text.split([';', '\n']) {
        let query = query.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if query.is_empty() || query.starts_with('#') {
            continue;
        }
        match exec_query_on(sites, query, modname) {
            Ok(n) => found += n,
            Err(e) => error = Some(e),
        }
    }
    match error {
        Some(e) => Err(e),
        None => Ok(found),
    }
}

/// [`exec_queries_on`] the image's callsites (a `control` write).
pub fn exec_queries(text: &str, modname: Option<&str>) -> Result<usize, QueryError> {
    exec_queries_on(callsites(), text, modname)
}

/// Linux `next_arg` (lib/cmdline.c): one `param[=val]` of a command line,
/// with `"` quoting anywhere in it; the quotes around a value (or the
/// whole argument) are dropped.
fn next_arg(args: &str) -> (&str, Option<&str>, &str) {
    let b = args.as_bytes();
    let mut i = 0;
    let mut in_quote = false;
    let mut equals = None;
    let quoted = b.first() == Some(&b'"');
    if quoted {
        i = 1;
        in_quote = true;
    }
    let start = i;
    while i < b.len() {
        if b[i].is_ascii_whitespace() && !in_quote {
            break;
        }
        if equals.is_none() && b[i] == b'=' {
            equals = Some(i);
        }
        if b[i] == b'"' {
            in_quote = !in_quote;
        }
        i += 1;
    }
    let end = i;
    let rest = &args[end..];
    let mut word_end = end;
    if quoted && word_end > start && b[word_end - 1] == b'"' {
        word_end -= 1;
    }
    match equals {
        Some(eq) => {
            let param = &args[start..eq];
            let mut val = &args[eq + 1..word_end.max(eq + 1)];
            if let Some(v) = val.strip_prefix('"') {
                val = v.strip_suffix('"').unwrap_or(v);
            }
            (param, Some(val), rest)
        }
        None => (&args[start..word_end.max(start)], None, rest),
    }
}

/// `dynamic_debug_init`'s `parse_args(.., ddebug_dyndbg_boot_param_cb)`
/// over `sites`: every `dyndbg=<queries>` (all modules) and
/// `<module>.dyndbg[=<queries>]` (that module; no value is `+p`) before
/// `--`. Failing queries do not stop the rest. The parameters applied.
pub fn apply_boot_params_on(sites: &[Callsite], cmdline: &str) -> usize {
    let mut applied = 0;
    let mut rest = cmdline;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if rest.is_empty() {
            break;
        }
        let (param, val, after) = next_arg(rest);
        rest = after;
        if param == "--" && val.is_none() {
            break;
        }
        let (modname, name) = match param.split_once('.') {
            Some((m, n)) => (Some(m), n),
            None => (None, param),
        };
        if name != "dyndbg" {
            continue;
        }
        let _ = exec_queries_on(sites, val.unwrap_or("+p"), modname);
        applied += 1;
    }
    applied
}

/// [`apply_boot_params_on`] the image's callsites.
pub fn apply_boot_params(cmdline: &str) -> usize {
    apply_boot_params_on(callsites(), cmdline)
}

// ── emitting ────────────────────────────────────────────────────────

/// The calling thread's id as its own pid namespace numbers it
/// (`task_pid_vnr(current)`), installed by the layer that knows tasks.
static TID_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the `t` flag's thread-id source.
pub fn set_tid_hook(hook: fn() -> u64) {
    TID_HOOK.store(hook as usize, Ordering::Release);
}

fn current_tid() -> u64 {
    let raw = TID_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return 0;
    }
    // SAFETY: only `set_tid_hook` stores here, always a `fn() -> u64`.
    let hook: fn() -> u64 = unsafe { core::mem::transmute(raw) };
    hook()
}

/// `__dynamic_emit_prefix`: `[tid] ` (or `<intr> `), then `module:`,
/// `function:`, `file:` and `line:` per the site's flags, and a space
/// after any of the last four.
#[derive(Debug)]
pub struct Prefix<'a>(pub &'a Callsite);

impl fmt::Display for Prefix<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let site = self.0;
        let flags = site.flags();
        if flags & FLAG_INCL_ANY == 0 {
            return Ok(());
        }
        if flags & FLAG_TID != 0 {
            if narf_lib::context::in_irq() {
                f.write_str("<intr> ")?;
            } else {
                write!(f, "[{}] ", current_tid())?;
            }
        }
        let mut any = false;
        if flags & FLAG_MODNAME != 0 {
            write!(f, "{}:", site.module())?;
            any = true;
        }
        if flags & FLAG_FUNCNAME != 0 {
            write!(f, "{}:", site.function_name())?;
            any = true;
        }
        if flags & FLAG_SOURCENAME != 0 {
            write!(f, "{}:", site.file)?;
            any = true;
        }
        if flags & FLAG_LINENO != 0 {
            write!(f, "{}:", site.line)?;
            any = true;
        }
        if any {
            f.write_str(" ")?;
        }
        Ok(())
    }
}

/// `LOGLEVEL_DEBUG`.
const LOGLEVEL_DEBUG: u32 = 7;

/// `__dynamic_pr_debug`: `KERN_DEBUG` prefix and message, one record.
pub fn pr_debug(site: &Callsite, args: fmt::Arguments<'_>) {
    let _ = writeln!(
        crate::PriorityWriter::<LOGLEVEL_DEBUG>,
        "{}{}",
        Prefix(site),
        args
    );
}

/// `__dynamic_dev_dbg`: prefix, `<driver> <device>: `, message.
pub fn dev_dbg(
    site: &Callsite,
    driver: &dyn fmt::Display,
    device: &dyn fmt::Display,
    args: fmt::Arguments<'_>,
) {
    let _ = writeln!(
        crate::PriorityWriter::<LOGLEVEL_DEBUG>,
        "{}{} {}: {}",
        Prefix(site),
        driver,
        device,
        args
    );
}

/// The callsite descriptor of one debug print (`DEFINE_DYNAMIC_DEBUG_METADATA`):
/// an expression of type `&'static Callsite`. `$class` is an
/// `Option<&'static str>`, `$fmt` the format string as listed.
#[doc(hidden)]
#[macro_export]
macro_rules! __dyndbg_callsite {
    ($class:expr, $fmt:expr) => {{
        static __NARF_DYNDBG_FLAGS: ::core::sync::atomic::AtomicU8 =
            ::core::sync::atomic::AtomicU8::new(0);
        fn __narf_dyndbg_fn() -> &'static str {
            fn f() {}
            $crate::dynamic_debug::function_from_type_name(::core::any::type_name_of_val(&f))
        }
        #[used]
        #[link_section = "narf.dyndbg"]
        static __NARF_DYNDBG_SITE: $crate::dynamic_debug::Callsite =
            $crate::dynamic_debug::Callsite {
                module_path: ::core::module_path!(),
                file: ::core::file!(),
                line: ::core::line!(),
                format: $fmt,
                class: $class,
                function: __narf_dyndbg_fn,
                flags: &__NARF_DYNDBG_FLAGS,
            };
        &__NARF_DYNDBG_SITE
    }};
}

/// Linux `pr_debug(fmt, ...)` under `CONFIG_DYNAMIC_DEBUG`: a `KERN_DEBUG`
/// message that prints only while its callsite's `p` flag is set
/// (`dynamic_debug/control`, `dyndbg=`). Like `klog!`, the message gets a
/// newline. `pr_debug!(class: "NAME", ...)` puts the site in class `NAME`
/// (`__pr_debug_cls`).
#[macro_export]
macro_rules! pr_debug {
    (class: $class:expr, $fmt:literal $($arg:tt)*) => {{
        let site = $crate::__dyndbg_callsite!(
            ::core::option::Option::Some($class),
            ::core::concat!($fmt, "\n")
        );
        if site.enabled() {
            $crate::dynamic_debug::pr_debug(site, ::core::format_args!($fmt $($arg)*));
        }
    }};
    ($fmt:literal $($arg:tt)*) => {{
        let site = $crate::__dyndbg_callsite!(
            ::core::option::Option::None,
            ::core::concat!($fmt, "\n")
        );
        if site.enabled() {
            $crate::dynamic_debug::pr_debug(site, ::core::format_args!($fmt $($arg)*));
        }
    }};
}

/// Linux `dev_dbg(dev, fmt, ...)` under `CONFIG_DYNAMIC_DEBUG`:
/// `dev_dbg!(driver, device, "fmt", ...)` prints
/// `<prefix><driver> <device>: <message>` (`dev_driver_string`,
/// `dev_name`) while the callsite's `p` flag is set.
#[macro_export]
macro_rules! dev_dbg {
    ($driver:expr, $device:expr, $fmt:literal $($arg:tt)*) => {{
        let site = $crate::__dyndbg_callsite!(
            ::core::option::Option::None,
            ::core::concat!($fmt, "\n")
        );
        if site.enabled() {
            $crate::dynamic_debug::dev_dbg(
                site,
                &$driver,
                &$device,
                ::core::format_args!($fmt $($arg)*),
            );
        }
    }};
}

#[path = "dynamic_debug_tests.rs"]
mod tests;
