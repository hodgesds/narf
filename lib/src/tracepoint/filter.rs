// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2009 Tom Zanussi <tzanussi@gmail.com>
// Linux sources for portions of this file:
// - kernel/trace/trace_events_filter.c (GPL-2.0)
// - lib/glob.c (MIT OR GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The language, the translation to a list of
// predicates with branches (calc_stack, predicate_parse, parse_pred), the
// comparisons and the pattern matches are adapted from those files. NARF keeps
// predicates as an enum and reads a record with bounds checks.

//! Filters over an event's record: `prev_pid != 0 && next_comm ~ "perf*"`.
//!
//! A filter is compiled for one event, where it may allocate, and tested in the
//! context of the event, where it neither allocates nor waits.

use super::format::{Format, COMMON_FIELDS};
use super::{COMM_LEN, DATA_LOC};
use crate::cpumask::CpuMask;
use alloc::vec::Vec;

/// What `create_filter` returns, negated: `EINVAL`, or for a filter whose
/// parentheses or quotes do not match one of `calc_stack`'s own results, which
/// go to user space as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterError(pub i32);

const INVALID: FilterError = FilterError(22);
const TOO_MANY_CLOSE: FilterError = FilterError(1);
const TOO_MANY_OPEN: FilterError = FilterError(2);
const MISSING_QUOTE: FilterError = FilterError(3);
/// `predicate_parse` returns a plain -1 for most syntax errors.
const SYNTAX: FilterError = FilterError(1);

/// `MAX_FILTER_STR_VAL`.
const MAX_TEXT: usize = 256;
/// `USTRING_BUF_SIZE`.
const USER_TEXT: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Glob,
    Ne,
    Eq,
    Le,
    Lt,
    Ge,
    Gt,
    And,
}

/// `ops`: "'<=' must be before '<'".
const OPS: [(&[u8], Op); 8] = [
    (b"~", Op::Glob),
    (b"!=", Op::Ne),
    (b"==", Op::Eq),
    (b"<=", Op::Le),
    (b"<", Op::Lt),
    (b">=", Op::Ge),
    (b">", Op::Gt),
    (b"&", Op::And),
];

/// `enum regex_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Match {
    Full,
    Front,
    Middle,
    End,
    Glob,
}

#[derive(Clone, Debug)]
struct Pattern {
    how: Match,
    text: Vec<u8>,
    inverted: bool,
}

/// `field->filter_type`, with the field's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Number {
        offset: usize,
        size: usize,
        signed: bool,
    },
    /// `FILTER_STATIC_STRING`.
    Array {
        offset: usize,
        size: usize,
    },
    /// `FILTER_DYN_STRING`.
    Text {
        offset: usize,
    },
    /// `FILTER_PTR_STRING`.
    Pointer {
        offset: usize,
    },
    Cpu,
    Comm,
    /// `FILTER_STACKTRACE`, which only histograms use.
    Stacktrace,
}

impl Source {
    /// `is_string_field`.
    fn is_text(self) -> bool {
        matches!(
            self,
            Self::Array { .. } | Self::Text { .. } | Self::Pointer { .. } | Self::Comm
        )
    }
}

#[derive(Clone, Debug)]
enum Test {
    Number {
        source: Source,
        op: Op,
        value: u64,
    },
    Cpus {
        source: Source,
        op: Op,
        cpus: CpuMask,
    },
    Text {
        source: Source,
        pattern: Pattern,
    },
    /// `.ustring`: the text that the pointer in the field points to.
    UserText {
        offset: usize,
        pattern: Pattern,
    },
    /// `.function`: an address in the function from `start` up to `end`.
    Function {
        offset: usize,
        inside: bool,
        start: u64,
        end: u64,
    },
    /// `FILTER_PRED_FN_NOP`.
    Never,
}

#[derive(Clone, Debug)]
struct Step {
    test: Test,
    when_to_branch: bool,
    /// The step after which the test goes on.
    target: isize,
}

/// A compiled filter.
#[derive(Clone, Debug)]
pub struct Filter {
    steps: Vec<Step>,
}

/// Which function to look up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Symbol<'a> {
    Name(&'a str),
    Address(u64),
}

/// Finds the first address of a function and the one behind its last.
pub type Symbols = fn(Symbol<'_>) -> Option<(u64, u64)>;

/// What a test may look at besides the record.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    pub cpu: usize,
    /// The running task's name.
    pub comm: &'a [u8; COMM_LEN],
    /// Reads the running task's memory without a page fault, and returns how
    /// many bytes it got.
    pub read_user: fn(u64, &mut [u8]) -> usize,
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r' | 0xA0)
}

/// The byte at `at`, 0 behind the end as in a C string.
fn at(text: &[u8], at: usize) -> u8 {
    text.get(at).copied().unwrap_or(0)
}

/// `calc_stack`: check the quotes and the parentheses.
fn check_nesting(text: &[u8]) -> Result<(), FilterError> {
    let mut quote = 0;
    let mut open = 0usize;
    for &byte in text {
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' => quote = byte,
            b'(' => open += 1,
            b')' => open = open.checked_sub(1).ok_or(TOO_MANY_CLOSE)?,
            _ => {}
        }
    }
    if quote != 0 {
        return Err(MISSING_QUOTE);
    }
    if open != 0 {
        return Err(TOO_MANY_OPEN);
    }
    Ok(())
}

/// What an open parenthesis is to do once it closes, besides its inversion.
#[derive(Clone, Copy, Debug)]
struct Level {
    invert: bool,
    and: bool,
    or: bool,
}

impl Filter {
    /// `create_filter` for the event `format`.
    pub fn compile(format: &Format, text: &str, symbols: Symbols) -> Result<Self, FilterError> {
        let text = text.as_bytes();
        check_nesting(text)?;
        // process_preds: "if (!nr_preds) return -EINVAL;".
        if text
            .iter()
            .all(|&byte| is_space(byte) || matches!(byte, b'(' | b')'))
        {
            return Err(INVALID);
        }
        let mut steps: Vec<Step> = Vec::new();
        let mut inverts: Vec<bool> = Vec::new();
        let mut levels = alloc::vec![Level {
            invert: false,
            and: false,
            or: false,
        }];
        let mut invert = false;
        let mut next = 0;
        'expression: while next < text.len() {
            let byte = text[next];
            if is_space(byte) {
                next += 1;
                continue;
            }
            if byte == b'(' {
                levels.push(Level {
                    invert,
                    and: false,
                    or: false,
                });
                next += 1;
                continue;
            }
            // is_not
            if byte == b'!' && !matches!(at(text, next + 1), b'=' | b'~') {
                invert = !invert;
                next += 1;
                continue;
            }
            let (test, len) = parse_test(format, &text[next..], symbols)?;
            next += len;
            inverts.push(invert);
            steps.push(Step {
                test,
                when_to_branch: false,
                target: steps.len() as isize - 1,
            });
            let last = steps.len() - 1;
            loop {
                let byte = at(text, next);
                next += 1;
                if byte != 0 && is_space(byte) {
                    continue;
                }
                match byte {
                    0 | b')' => {}
                    b'&' | b'|' if at(text, next) == byte => next += 1,
                    _ => return Err(SYNTAX),
                }
                let level = levels.last_mut().ok_or(SYNTAX)?;
                invert = level.invert;
                if level.and {
                    update_steps(&mut steps, last, invert);
                    level.and = false;
                }
                if byte == b'&' {
                    level.and = true;
                    break;
                }
                if level.or {
                    update_steps(&mut steps, last, !invert);
                    level.or = false;
                }
                if byte == b'|' {
                    level.or = true;
                    break;
                }
                if byte == 0 {
                    break 'expression;
                }
                if levels.len() == 1 {
                    return Err(TOO_MANY_CLOSE);
                }
                levels.pop();
            }
        }
        if levels.len() != 1 {
            return Err(SYNTAX);
        }
        let count = steps.len();
        let Some(last) = steps.last_mut() else {
            return Err(INVALID);
        };
        last.target = count as isize;
        last.when_to_branch = false;
        // The entries behind the last step are "true" and "false"; neither has
        // a branch to follow.
        for index in (0..count - 1).rev() {
            let target = steps[index].target;
            let aim = usize::try_from(target).ok().and_then(|at| steps.get(at));
            let Some((branch, further)) = aim.map(|aim| (aim.when_to_branch, aim.target)) else {
                continue;
            };
            if steps[index].when_to_branch == branch {
                steps[index].target = further;
            }
        }
        for (index, (step, invert)) in steps.iter_mut().zip(inverts).enumerate() {
            step.when_to_branch ^= invert;
            // "Make sure the program always moves forward".
            if step.target <= index as isize {
                return Err(INVALID);
            }
        }
        Ok(Self { steps })
    }

    /// `filter_match_preds`: whether `record` is to be kept.
    pub fn matches(&self, record: &[u8], context: &Context<'_>) -> bool {
        let mut index = 0;
        while let Some(step) = self.steps.get(index) {
            if step.test.holds(record, context) == step.when_to_branch {
                index = step.target.unsigned_abs();
            }
            index += 1;
        }
        // The entry "true" is right behind the last step.
        index == self.steps.len()
    }
}

/// `update_preds`.
fn update_steps(steps: &mut [Step], last: usize, invert: bool) {
    let target = steps[last].target;
    let Ok(before) = usize::try_from(target) else {
        return;
    };
    let further = steps[before].target;
    steps[before].when_to_branch = invert;
    steps[before].target = last as isize;
    steps[last].target = further;
}

/// `trace_find_event_field`: the event's own fields come first, then the
/// generic and then the common ones.
fn find_field(format: &Format, name: &str) -> Option<Source> {
    if let Some(field) = format.fields.iter().find(|field| field.name == name) {
        let offset = field.offset;
        return Some(if field.ty == DATA_LOC {
            Source::Text { offset }
        } else if field.len != 0 && field.ty == "char" {
            Source::Array {
                offset,
                size: field.size,
            }
        } else if matches!(field.ty, "char *" | "const char *") {
            Source::Pointer { offset }
        } else {
            Source::Number {
                offset,
                size: field.size,
                signed: field.signed,
            }
        });
    }
    match name {
        "CPU" | "cpu" | "common_cpu" => return Some(Source::Cpu),
        "COMM" | "comm" => return Some(Source::Comm),
        "stacktrace" | "STACKTRACE" => return Some(Source::Stacktrace),
        _ => {}
    }
    COMMON_FIELDS
        .iter()
        .find(|(_, field, ..)| *field == name)
        .map(|&(_, _, offset, size, signed)| Source::Number {
            offset,
            size,
            signed,
        })
}

/// `kstrtoull` with base 0, for the letters and digits of `text`.
fn parse_unsigned(text: &[u8]) -> Option<u64> {
    let text = core::str::from_utf8(text).ok()?;
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    match text.strip_prefix('0') {
        Some("") => Some(0),
        Some(octal) => u64::from_str_radix(octal, 8).ok(),
        None => text.parse().ok(),
    }
}

/// `kstrtoll`.
fn parse_signed(text: &[u8]) -> Option<u64> {
    match text.strip_prefix(b"-") {
        Some(rest) => {
            let value = parse_unsigned(rest)?;
            (value <= 1 << 63).then_some(value.wrapping_neg())
        }
        None => parse_unsigned(text).filter(|&value| i64::try_from(value).is_ok()),
    }
}

/// `parse_pred`: the test that `text` starts with, and its length.
fn parse_test(
    format: &Format,
    text: &[u8],
    symbols: Symbols,
) -> Result<(Test, usize), FilterError> {
    let name_len = text
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count();
    if name_len == 0 {
        return Err(SYNTAX);
    }
    let name = core::str::from_utf8(&text[..name_len]).map_err(|_| INVALID)?;
    let source = find_field(format, name).ok_or(INVALID)?;
    let mut i = name_len;
    let user_text = text[i..].starts_with(b".ustring");
    if user_text {
        i += b".ustring".len();
    }
    let function = text[i..].starts_with(b".function");
    if function {
        i += b".function".len();
    }
    let skip_space = |mut i: usize| {
        while is_space(at(text, i)) {
            i += 1;
        }
        i
    };
    i = skip_space(i);
    let &(sign, op) = OPS
        .iter()
        .find(|(sign, _)| text[i..].starts_with(sign))
        .ok_or(INVALID)?;
    i = skip_space(i + sign.len());
    if function {
        return parse_function(source, op, text, i, symbols);
    }
    if text[i..].starts_with(b"CPUS") {
        return parse_cpus(source, op, text, i + 4);
    }
    let first = at(text, i);
    if matches!(first, b'\'' | b'"') {
        if !matches!(op, Op::Ne | Op::Glob | Op::Eq) || !source.is_text() {
            return Err(INVALID);
        }
        let start = i + 1;
        let len = text[start..]
            .iter()
            .position(|&byte| byte == first)
            .ok_or(INVALID)?;
        if len >= MAX_TEXT {
            return Err(INVALID);
        }
        let pattern = Pattern::new(op, &text[start..start + len]);
        let test = match source {
            Source::Pointer { offset } if user_text => Test::UserText { offset, pattern },
            // A pointer into the kernel's own memory; no event has one.
            Source::Pointer { .. } => Test::Never,
            _ => Test::Text { source, pattern },
        };
        return Ok((test, start + len + 1));
    }
    if first.is_ascii_digit() || first == b'-' {
        if source.is_text() || op == Op::Glob {
            return Err(INVALID);
        }
        let start = i;
        if first == b'-' {
            i += 1;
        }
        while at(text, i).is_ascii_alphanumeric() {
            i += 1;
        }
        // "0xfeedfacedeadbeef is 18 chars max"
        if i - start >= 24 {
            return Err(INVALID);
        }
        let digits = &text[start..i];
        let signed = match source {
            Source::Number { signed, .. } => signed,
            Source::Cpu => true,
            _ => false,
        };
        let value = if signed {
            parse_signed(digits)
        } else {
            parse_unsigned(digits)
        }
        .ok_or(INVALID)?;
        return Ok((number_test(source, op, value), i));
    }
    Err(INVALID)
}

/// `select_comparison_fn`: nothing is equal to a field of an odd size.
fn number_test(source: Source, op: Op, value: u64) -> Test {
    match source {
        Source::Number {
            size: 1 | 2 | 4 | 8,
            ..
        }
        | Source::Cpu => Test::Number { source, op, value },
        _ => Test::Never,
    }
}

fn parse_function(
    source: Source,
    op: Op,
    text: &[u8],
    start: usize,
    symbols: Symbols,
) -> Result<(Test, usize), FilterError> {
    let offset = match source {
        Source::Number {
            offset, size: 8, ..
        }
        | Source::Pointer { offset } => offset,
        _ => return Err(INVALID),
    };
    if !matches!(op, Op::Eq | Op::Ne) {
        return Err(INVALID);
    }
    let digits = at(text, start).is_ascii_digit();
    let len = text[start..]
        .iter()
        .take_while(|byte| {
            if digits {
                byte.is_ascii_alphanumeric()
            } else {
                !is_space(**byte)
            }
        })
        .count();
    let operand = &text[start..start + len];
    let (start_at, end) = if digits {
        symbols(Symbol::Address(parse_unsigned(operand).ok_or(INVALID)?))
    } else {
        symbols(Symbol::Name(
            core::str::from_utf8(operand).map_err(|_| INVALID)?,
        ))
    }
    .ok_or(INVALID)?;
    Ok((
        Test::Function {
            offset,
            inside: op == Op::Eq,
            start: start_at,
            end,
        },
        start + len,
    ))
}

/// `CPUS{list}`, from the brace at `open` on.
fn parse_cpus(
    source: Source,
    op: Op,
    text: &[u8],
    open: usize,
) -> Result<(Test, usize), FilterError> {
    if source.is_text() || source == Source::Stacktrace {
        return Err(INVALID);
    }
    if !matches!(op, Op::Eq | Op::Ne | Op::And) || at(text, open) != b'{' {
        return Err(INVALID);
    }
    let start = open + 1;
    let len = text[start..]
        .iter()
        .position(|&byte| byte == b'}')
        .ok_or(INVALID)?;
    let list = core::str::from_utf8(&text[start..start + len]).map_err(|_| INVALID)?;
    if list.is_empty() {
        return Err(INVALID);
    }
    let cpus = CpuMask::parse_list(list, crate::smp::cpu_id_bound()).map_err(|_| INVALID)?;
    let end = start + len + 1;
    // "if the user-provided mask has a weight of one then we can treat it as a
    // scalar input."
    if cpus.count() == 1 {
        let cpu = cpus.first().unwrap_or(0) as u64;
        let op = if op == Op::And { Op::Eq } else { op };
        return Ok((number_test(source, op, cpu), end));
    }
    let test = match number_test(source, op, 0) {
        Test::Never => Test::Never,
        _ => Test::Cpus { source, op, cpus },
    };
    Ok((test, end))
}

impl Pattern {
    /// `filter_build_regex` and `filter_parse_regex`.
    fn new(op: Op, text: &[u8]) -> Self {
        let whole = |text: &[u8], how, inverted| Self {
            how,
            text: Vec::from(text),
            inverted,
        };
        if op != Op::Glob {
            return whole(text, Match::Full, op == Op::Ne);
        }
        let (text, inverted) = match text.strip_prefix(b"!") {
            Some(rest) => (rest, true),
            None => (text, false),
        };
        if text.first().is_some_and(u8::is_ascii_digit) {
            // MATCH_INDEX: "should not happen, but if it does, match full".
            return whole(text, Match::Full, inverted);
        }
        let mut how = Match::Full;
        let mut end = text.len();
        for (index, &byte) in text.iter().enumerate() {
            match byte {
                b'*' if index == 0 => how = Match::End,
                b'*' if index == text.len() - 1 => {
                    how = if how == Match::End {
                        Match::Middle
                    } else {
                        Match::Front
                    };
                    end = index;
                }
                b'*' | b'[' | b'?' | b'\\' => return whole(text, Match::Glob, inverted),
                _ => {}
            }
        }
        let start = usize::from(text.first() == Some(&b'*'));
        whole(text.get(start..end).unwrap_or(&[]), how, inverted)
    }

    /// The match functions of `trace_events_filter.c` on a string in `field`.
    fn matches(&self, field: &[u8]) -> bool {
        let len = field
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(field.len());
        let text = &field[..len];
        let found = match self.how {
            Match::Full => text == self.text,
            Match::Front => text.starts_with(&self.text),
            Match::Middle => {
                self.text.is_empty() || text.windows(self.text.len()).any(|part| part == self.text)
            }
            // The end of the field, not that of a shorter string in it.
            Match::End => field
                .len()
                .checked_sub(1)
                .is_some_and(|end| field[..end].ends_with(&self.text)),
            Match::Glob => glob(&self.text, text),
        };
        found != self.inverted
    }
}

/// `glob_match`.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where to go back to after a mismatch: behind the last `*`.
    let mut back: Option<(usize, usize)> = None;
    loop {
        let byte = at(text, t);
        let want = at(pattern, p);
        p += 1;
        t += 1;
        let matched = match want {
            b'?' => {
                if byte == 0 {
                    return false;
                }
                true
            }
            b'*' => {
                if at(pattern, p) == 0 {
                    return true;
                }
                t -= 1;
                back = Some((p, t));
                true
            }
            b'[' => {
                if byte == 0 {
                    return false;
                }
                match class(pattern, p, byte) {
                    Some((matched, end)) => {
                        if matched {
                            p = end;
                        }
                        matched
                    }
                    // A bracket without its other half stands for itself.
                    None => byte == b'[',
                }
            }
            _ => {
                let want = if want == b'\\' {
                    p += 1;
                    at(pattern, p - 1)
                } else {
                    want
                };
                if byte == 0 && want == 0 {
                    return true;
                }
                byte == want
            }
        };
        if matched {
            continue;
        }
        let Some((from, start)) = back else {
            return false;
        };
        if byte == 0 {
            return false;
        }
        p = from;
        t = start + 1;
        back = Some((from, start + 1));
    }
}

/// Whether `byte` is in the character class whose `[` is before `start`, and
/// the position behind its `]`. `None` for one without a `]`.
fn class(pattern: &[u8], start: usize, byte: u8) -> Option<(bool, usize)> {
    let inverted = at(pattern, start) == b'!';
    let mut i = start + usize::from(inverted);
    let mut matched = false;
    let mut from = at(pattern, i);
    i += 1;
    loop {
        if from == 0 {
            return None;
        }
        let mut to = from;
        if at(pattern, i) == b'-' && at(pattern, i + 1) != b']' {
            to = at(pattern, i + 1);
            if to == 0 {
                return None;
            }
            i += 2;
        }
        matched |= from <= byte && byte <= to;
        from = at(pattern, i);
        i += 1;
        if from == b']' {
            return Some((matched != inverted, i));
        }
    }
}

/// The number of `size` bytes at `offset`, extended by its sign.
fn number(record: &[u8], offset: usize, size: usize, signed: bool) -> u64 {
    let mut bytes = [0u8; 8];
    if let (Some(from), Some(to)) = (record.get(offset..offset + size), bytes.get_mut(..size)) {
        to.copy_from_slice(from);
    }
    extend(u64::from_le_bytes(bytes), size, signed)
}

/// The low `size` bytes of `value` as a number of that size.
fn extend(value: u64, size: usize, signed: bool) -> u64 {
    let unused = 64 - 8 * size.clamp(1, 8) as u32;
    if signed {
        (((value << unused) as i64) >> unused) as u64
    } else {
        (value << unused) >> unused
    }
}

fn compare(op: Op, have: u64, want: u64, signed: bool) -> bool {
    use core::cmp::Ordering;
    let order = if signed {
        (have as i64).cmp(&(want as i64))
    } else {
        have.cmp(&want)
    };
    match op {
        Op::Eq => order == Ordering::Equal,
        Op::Ne => order != Ordering::Equal,
        Op::Le => order != Ordering::Greater,
        Op::Lt => order == Ordering::Less,
        Op::Ge => order != Ordering::Less,
        Op::Gt => order == Ordering::Greater,
        Op::And => have & want != 0,
        Op::Glob => false,
    }
}

impl Test {
    fn holds(&self, record: &[u8], context: &Context<'_>) -> bool {
        match self {
            Self::Number { source, op, value } => match *source {
                Source::Number {
                    offset,
                    size,
                    signed,
                } => compare(
                    *op,
                    number(record, offset, size, signed),
                    extend(*value, size, signed),
                    signed,
                ),
                // filter_pred_cpu compares ints and knows no `&`.
                Source::Cpu if *op != Op::And => {
                    compare(*op, context.cpu as u64, extend(*value, 4, true), true)
                }
                _ => false,
            },
            Self::Cpus { source, op, cpus } => {
                let cpu = match *source {
                    Source::Number { offset, size, .. } => number(record, offset, size, false),
                    _ => context.cpu as u64,
                };
                // do_filter_scalar_cpumask: a list of several CPUs is never
                // equal to one.
                match op {
                    Op::Ne => cpu < crate::smp::cpu_id_bound() as u64,
                    Op::And => usize::try_from(cpu).is_ok_and(|cpu| cpus.contains(cpu)),
                    _ => false,
                }
            }
            Self::Text { source, pattern } => match *source {
                Source::Array { offset, size } => record
                    .get(offset..offset + size)
                    .is_some_and(|field| pattern.matches(field)),
                Source::Text { offset } => {
                    let place = number(record, offset, 4, false) as usize;
                    let (start, len) = (place & 0xFFFF, place >> 16);
                    record
                        .get(start..start + len)
                        .is_some_and(|field| pattern.matches(field))
                }
                Source::Comm => pattern.matches(context.comm),
                _ => false,
            },
            Self::UserText { offset, pattern } => {
                user_text_matches(number(record, *offset, 8, false), pattern, context)
            }
            Self::Function {
                offset,
                inside,
                start,
                end,
            } => (*start..*end).contains(&number(record, *offset, 8, false)) == *inside,
            Self::Never => false,
        }
    }
}

/// `filter_pred_pchar_user`: nothing matches text that cannot be read. Out of
/// line for its buffer.
#[inline(never)]
fn user_text_matches(address: u64, pattern: &Pattern, context: &Context<'_>) -> bool {
    let mut buffer = [0u8; USER_TEXT];
    let got = (context.read_user)(address, &mut buffer).min(USER_TEXT);
    match buffer[..got].iter().position(|&byte| byte == 0) {
        Some(end) => pattern.matches(&buffer[..=end]),
        None if got == USER_TEXT => {
            // strncpy_from_user_nofault ends what it cuts.
            buffer[USER_TEXT - 1] = 0;
            pattern.matches(&buffer)
        }
        None => false,
    }
}
