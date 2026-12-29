// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Source guard: a lock taken in the head of an `if let`, `while let`, `match`
//! or `for` stays locked for the whole body.
//!
//! ```text
//! if let Some(entry) = QUEUE.lock().pop() {
//!     free(entry); // QUEUE is still locked, and an `else` would be too
//! }
//! ```
//!
//! The guard is a temporary of the head, and those live to the end of the
//! statement (in edition 2021 also through every `else`). The reader sees a
//! lock taken for one expression. What the body calls runs under it, and
//! deadlocks as soon as it takes the lock again, frees what does, or sleeps.
//!
//! Two shapes are refused:
//!
//! - the head's value owns nothing of the lock (`.take()`, `.pop()`,
//!   `.cloned()`, `.is_some()`, a copy through `*`), and the body calls
//!   something: there is no reason to keep the lock, so bind the value with its
//!   own `let` first, which gives the lock back;
//! - the body takes the lock of its own head again.
//!
//! A head that borrows from the guard is left alone, since its body does need
//! the lock. The scan reads tokens, not types: it knows the methods that
//! return an owned value by name.

use std::path::{Path, PathBuf};

/// One token. A punctuation token is a single character, a string or character
/// literal is one token with its quotes, and comments are gone.
#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    line: usize,
    word: bool,
}

fn starts_word(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || !byte.is_ascii()
}

fn in_word(byte: u8) -> bool {
    starts_word(byte) || byte.is_ascii_digit()
}

/// The end of the word that `from` is in.
fn word_end(bytes: &[u8], from: usize) -> usize {
    let rest = &bytes[from..];
    from + rest.iter().take_while(|&&b| in_word(b)).count()
}

/// The end of a string or character literal whose opening quote is at `open`.
fn quoted_end(bytes: &[u8], open: usize) -> usize {
    let quote = bytes[open];
    let mut at = open + 1;
    while at < bytes.len() && bytes[at] != quote {
        at += if bytes[at] == b'\\' { 2 } else { 1 };
    }
    (at + 1).min(bytes.len())
}

/// The end of a raw string whose `#`s or quote begin at `from`; `None` if none
/// begins there.
fn raw_end(source: &str, from: usize) -> Option<usize> {
    let hashes = source[from..].bytes().take_while(|&b| b == b'#').count();
    let open = from + hashes;
    if source.as_bytes().get(open) != Some(&b'"') {
        return None;
    }
    let close = format!("\"{}", "#".repeat(hashes));
    let length = source[open + 1..].find(&close);
    Some(length.map_or(source.len(), |l| open + 1 + l + close.len()))
}

/// The end of a block comment that begins at `from`. They nest.
fn comment_end(bytes: &[u8], from: usize) -> usize {
    let mut depth = 0;
    let mut at = from;
    while at < bytes.len() {
        let rest = &bytes[at..];
        if rest.starts_with(b"/*") {
            depth += 1;
            at += 2;
        } else if rest.starts_with(b"*/") {
            depth -= 1;
            at += 2;
            if depth == 0 {
                break;
            }
        } else {
            at += 1;
        }
    }
    at.min(bytes.len())
}

/// Whether a character literal, and not a lifetime, has its quote at `open`.
fn is_character(source: &str, open: usize) -> bool {
    let mut rest = source[open + 1..].chars();
    match rest.next() {
        Some('\\') => true,
        Some(_) => rest.next() == Some('\''),
        None => false,
    }
}

fn tokens(source: &str) -> Vec<Token<'_>> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    let mut line = 1;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let mut word = false;
        let mut keep = true;
        let end = if rest.starts_with(b"//") {
            keep = false;
            at + rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len())
        } else if rest.starts_with(b"/*") {
            keep = false;
            comment_end(bytes, at)
        } else if starts_word(rest[0]) {
            let end = word_end(bytes, at);
            let next = bytes.get(end).copied();
            match &source[at..end] {
                "r" | "br" | "cr" if matches!(next, Some(b'"' | b'#')) => {
                    raw_end(source, end).unwrap_or_else(|| {
                        // `r#match`: a name.
                        word = true;
                        word_end(bytes, end + 1)
                    })
                }
                "b" | "c" if next == Some(b'"') => quoted_end(bytes, end),
                "b" if next == Some(b'\'') => quoted_end(bytes, end),
                _ => {
                    word = true;
                    end
                }
            }
        } else if rest[0].is_ascii_digit() {
            word_end(bytes, at)
        } else if rest[0] == b'"' || (rest[0] == b'\'' && is_character(source, at)) {
            quoted_end(bytes, at)
        } else if rest[0] == b'\'' {
            word_end(bytes, at + 1)
        } else {
            keep = !rest[0].is_ascii_whitespace();
            at + 1
        };
        if keep {
            out.push(Token {
                text: &source[at..end],
                line,
                word,
            });
        }
        line += bytes[at..end].iter().filter(|&&b| b == b'\n').count();
        at = end;
    }
    out
}

/// A range of tokens, the end not included.
type Span = (usize, usize);

/// What a lock in its head may stay locked over.
struct Head<'a> {
    keyword: &'a str,
    line: usize,
    pattern: Option<Span>,
    value: Span,
    /// The block, and the `else` parts of an `if let`.
    bodies: Vec<Span>,
}

/// The methods whose value owns what it holds, when called without arguments.
/// `take` with one is an iterator's.
const OWNED: &[&str] = &[
    "take",
    "clone",
    "cloned",
    "copied",
    "pop",
    "pop_front",
    "pop_back",
    "pop_first",
    "pop_last",
    "upgrade",
    "is_some",
    "is_none",
    "is_empty",
    "len",
    "to_vec",
    "unwrap_or_default",
];

/// The same, called with arguments.
const OWNED_WITH_ARGUMENTS: &[&str] = &[
    "remove",
    "swap_remove",
    "insert",
    "replace",
    "contains",
    "contains_key",
    "split_off",
    "unwrap_or",
    "push",
    "drain",
];

/// Which of these a `for` can run over. A `drain` does borrow from the guard,
/// but it empties the list, so the list can be taken instead.
const OWNED_LISTS: &[&str] = &["take", "clone", "to_vec", "split_off", "drain"];

/// Words that a `(` may follow without a call.
const NOT_CALLED: &[&str] = &[
    "if", "match", "while", "for", "return", "in", "let", "else", "move", "as", "mut", "ref",
    "break",
];

struct Source<'a> {
    tokens: Vec<Token<'a>>,
    /// For a bracket, where its partner is.
    partner: Vec<usize>,
}

impl<'a> Source<'a> {
    /// `None` if the brackets do not pair.
    fn new(text: &'a str) -> Option<Self> {
        let tokens = tokens(text);
        let mut partner = vec![0; tokens.len()];
        let mut open = Vec::new();
        for (at, token) in tokens.iter().enumerate() {
            let opening = match token.text {
                "(" | "[" | "{" => {
                    open.push(at);
                    continue;
                }
                ")" => "(",
                "]" => "[",
                "}" => "{",
                _ => continue,
            };
            let begin = open.pop().filter(|&b| tokens[b].text == opening)?;
            partner[begin] = at;
            partner[at] = begin;
        }
        open.is_empty().then_some(Self { tokens, partner })
    }

    /// The token at `at`, or nothing past the end.
    fn at(&self, at: usize) -> &'a str {
        self.tokens.get(at).map_or("", |token| token.text)
    }

    /// The token `back` before `at`, or nothing before the beginning.
    fn before(&self, at: usize, back: usize) -> &'a str {
        at.checked_sub(back).map_or("", |at| self.at(at))
    }

    fn opens(&self, at: usize) -> bool {
        matches!(self.at(at), "(" | "[" | "{")
    }

    /// Past the token at `at`, or past the whole group that it opens.
    fn skip(&self, at: usize) -> usize {
        if self.opens(at) {
            self.partner[at] + 1
        } else {
            at + 1
        }
    }

    /// Whether a lock is taken at `at`: `.lock()`, `.try_lock()`, either with the
    /// `IrqsEnabled` of a plain spin lock, or `.lock_nested(level)`. Others that
    /// are named so take what is no lock of ours.
    fn takes_lock(&self, at: usize) -> bool {
        let name = self.at(at);
        if !matches!(name, "lock" | "try_lock" | "lock_nested")
            || self.before(at, 1) != "."
            || self.at(at + 1) != "("
        {
            return false;
        }
        let close = self.partner[at + 1];
        name == "lock_nested" || close == at + 2 || self.before(close, 1) == "IrqsEnabled"
    }

    /// Where the expression at the end of the block that opens at `open` begins,
    /// or the end of the block if there is none.
    fn tail(&self, open: usize) -> usize {
        let mut tail = open + 1;
        let mut at = open + 1;
        while at < self.partner[open] {
            let next = self.skip(at);
            if self.at(at) == ";" {
                tail = next;
            }
            at = next;
        }
        tail
    }

    /// The guards that the expression in `from..to` keeps to its end.
    fn guards(&self, from: usize, to: usize, out: &mut Vec<usize>) {
        let mut at = from;
        while at < to {
            match self.at(at) {
                "(" | "[" => {
                    let close = self.partner[at];
                    let first = if self.at(at + 1) == "move" { 2 } else { 1 };
                    // What a closure locks, it gives back when it returns.
                    if self.at(at + first) != "|" {
                        self.guards(at + 1, close, out);
                    }
                    at = close;
                }
                "|" if at > from && matches!(self.before(at, 1), "," | "(" | "=" | "move") => {
                    return;
                }
                "{" => {
                    // A block gives back what its statements locked, but the
                    // expression at its end is part of ours.
                    let close = self.partner[at];
                    let tail = self.tail(at);
                    let statement = matches!(
                        self.at(tail),
                        "let" | "if" | "match" | "for" | "while" | "loop" | "return"
                    );
                    if !statement {
                        self.guards(tail, close, out);
                    }
                    at = close;
                }
                _ if self.takes_lock(at) => out.push(at),
                _ => {}
            }
            at += 1;
        }
    }

    /// The first token at or after `from`, outside of brackets, that is
    /// `wanted`; `None` if one of `stop` or the end comes before it.
    fn find(&self, from: usize, wanted: &str, stop: &[&str]) -> Option<usize> {
        let mut at = from;
        while at < self.tokens.len() {
            let text = self.at(at);
            if text == wanted {
                return Some(at);
            }
            if stop.contains(&text) {
                return None;
            }
            at = self.skip(at);
        }
        None
    }

    /// The brace that opens the body of a head whose value begins at `value`.
    fn body(&self, value: usize) -> Option<usize> {
        let mut at = value;
        loop {
            let open = self.find(at, "{", &[";", "}", ")"])?;
            // A block that is, or begins, an expression.
            if open != value && !matches!(self.before(open, 1), "unsafe" | "=") {
                return Some(open);
            }
            at = self.skip(open);
        }
    }

    fn head(&self, at: usize) -> Option<Head<'a>> {
        let keyword = self.at(at);
        let (pattern, value) = match keyword {
            "if" | "while" if self.at(at + 1) == "let" => {
                let mut equals = self.find(at + 2, "=", &[";"])?;
                // `0..=9`
                while self.before(equals, 1) == "." {
                    equals = self.find(equals + 1, "=", &[";"])?;
                }
                (Some((at + 2, equals)), equals + 1)
            }
            "match" if self.before(at, 1) != "." => (None, at + 1),
            // Not `for<'a>`, nor the `for` of an `impl`.
            "for" if self.at(at + 1) != "<" => {
                let within = self.find(at + 1, "in", &[";", "{", "}", ")"])?;
                (Some((at + 1, within)), within + 1)
            }
            _ => return None,
        };
        let open = self.body(value)?;
        let mut end = self.partner[open];
        let mut bodies = vec![(open, end)];
        while keyword == "if" && self.at(end + 1) == "else" {
            let block = self.find(end + 2, "{", &[])?;
            bodies.push((end + 1, self.partner[block]));
            end = self.partner[block];
        }
        Some(Head {
            keyword,
            line: self.tokens[at].line,
            pattern,
            value: (value, open),
            bodies,
        })
    }

    /// Whether something is called in `span`. `Some(…)` and other
    /// constructors are not calls.
    fn calls(&self, (from, to): Span) -> bool {
        (from..to).any(|at| {
            let token = self.tokens[at];
            let called = self.at(at + 1) == "("
                && !NOT_CALLED.contains(&token.text)
                && !token.text.starts_with(|c: char| c.is_uppercase());
            token.word && (called || (self.at(at + 1) == "!" && self.opens(at + 2)))
        })
    }

    /// Whether the value of a `keyword`'s head has nothing of the lock in it.
    fn owned(&self, keyword: &str, (from, to): Span) -> bool {
        let copies = self.at(from) == "*";
        let mut last = to.saturating_sub(1);
        while last > from && self.at(last) == "?" {
            last -= 1;
        }
        if last <= from {
            return false;
        }
        let open = self.partner[last];
        if self.at(last) == "}" {
            // `{ …; value }` and `unsafe { value }`.
            let whole = open == from || (open == from + 1 && self.at(from) == "unsafe");
            return whole && self.owned(keyword, (self.tail(open), last));
        }
        if self.at(last) != ")" {
            return copies;
        }
        let name = self.before(open, 1);
        match self.before(open, 2) {
            "." if matches!(name, "lock" | "lock_nested") => copies,
            "." => {
                let bare = open + 1 == last;
                let owned = (bare && OWNED.contains(&name)) || OWNED_WITH_ARGUMENTS.contains(&name);
                owned && (keyword != "for" || OWNED_LISTS.contains(&name))
            }
            // `mem::take(&mut *list.lock())`
            ":" => matches!(name, "take" | "replace"),
            _ => false,
        }
    }

    /// Where the path begins whose `lock` is called at `lock`.
    fn receiver(&self, lock: usize) -> usize {
        let mut at = lock.saturating_sub(2);
        loop {
            while at > 0 && matches!(self.at(at), ")" | "]" | "?") {
                let end = if self.at(at) == "?" {
                    at
                } else {
                    self.partner[at]
                };
                at = end.saturating_sub(1);
            }
            let step = match (self.before(at, 2), self.before(at, 1)) {
                (_, ".") => 2,
                (":", ":") => 3,
                _ => return at,
            };
            if at < step {
                return at;
            }
            at -= step;
        }
    }

    fn same(&self, a: Span, b: Span) -> bool {
        let text = |(from, to): Span| self.tokens[from..to].iter().map(|token| token.text);
        text(a).eq(text(b))
    }

    /// The first line in the bodies that locks what the head keeps locked.
    fn locks_again(&self, head: &Head<'_>, guards: &[usize]) -> Option<usize> {
        let path = |lock: usize| (self.receiver(lock), lock - 1);
        for &guard in guards.iter().filter(|&&at| self.at(at) != "try_lock") {
            let held = path(guard);
            // `match self.lock() { self_ => … }`: another thing by that name.
            let renamed = head
                .pattern
                .is_some_and(|(from, to)| (from..to).any(|at| self.at(at) == self.at(held.0)));
            if renamed {
                continue;
            }
            let again = head
                .bodies
                .iter()
                .flat_map(|&(from, to)| from..to)
                .find(|&at| {
                    self.takes_lock(at) && self.at(at) != "try_lock" && self.same(path(at), held)
                });
            if let Some(at) = again {
                return Some(self.tokens[at].line);
            }
        }
        None
    }
}

/// The lines of `text` to change, and what is wrong with each.
fn findings(text: &str) -> Vec<(usize, String)> {
    let Some(source) = Source::new(text) else {
        return vec![(1, "the brackets do not pair, so it can't be read".into())];
    };
    let mut out = Vec::new();
    for at in 0..source.tokens.len() {
        let Some(head) = source.head(at) else {
            continue;
        };
        let mut guards = Vec::new();
        source.guards(head.value.0, head.value.1, &mut guards);
        if guards.is_empty() {
            continue;
        }
        if let Some(line) = source.locks_again(&head, &guards) {
            out.push((
                head.line,
                format!(
                    "the `{}` keeps its lock, and line {line} takes it again",
                    head.keyword
                ),
            ));
            continue;
        }
        // `match *lock.lock() { ref value => … }` does borrow.
        let borrows = source.at(head.value.0) == "*"
            && head
                .bodies
                .iter()
                .chain(&head.pattern)
                .any(|&(from, to)| (from..to).any(|at| source.at(at) == "ref"));
        if !borrows
            && source.owned(head.keyword, head.value)
            && head.bodies.iter().any(|&b| source.calls(b))
        {
            out.push((
                head.line,
                format!(
                    "the `{}` keeps its lock over a body that does not need it",
                    head.keyword
                ),
            ));
        }
    }
    out
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_sources(&entry.path(), out);
            }
        } else if kind.is_file() && name.ends_with(".rs") {
            out.push(entry.path());
        }
    }
}

fn lines(text: &str) -> Vec<usize> {
    findings(text).into_iter().map(|(line, _)| line).collect()
}

#[test]
fn a_lock_kept_for_nothing_is_found() {
    for bad in [
        "if let Some(w) = self.waker.lock().take() { w.wake(); }",
        "if let Some(w) = X.lock().get(&k).cloned() { w.wake(); }",
        "if let Some(w) = X.lock().as_ref().and_then(|w| w.upgrade()).clone() { w.wake(); }",
        "while let Some(work) = self.queue.lock().pop_front() { run(work); }",
        "match X.lock().remove(&key) { Some(v) => v.close(), None => {} }",
        "match X.lock().get(name).cloned()? { Node::File(f) => f.open(), _ => None }",
        "match *self.state.lock() { State::On => stop(), State::Off => {} }",
        "for waker in core::mem::take(&mut *WAKERS.lock()) { waker.wake(); }",
        "for waker in WAKERS.lock().drain(..) { waker.wake(); }",
        // The lock is kept through the `else` as well.
        "if let Some(v) = X.lock().take() { Some(v) } else { make() }",
        "if let Some(v) = X.lock().take() { v } else if y { make() } else { 0 }",
        "if let Some(v) = { let k = key(); X.lock().remove(&k) } { v.close(); }",
        "if let Some(hook) = unsafe { X.lock().take() } { hook(); }",
        "while let Some(v) = X.lock().pop() { println!(\"{v}\"); }",
        "if let 0..=9 = *X.lock() { reset(); }",
        "if let Some(w) = self.waker.lock(IrqsEnabled).take() { w.wake(); }",
        "if let Some(w) = X.lock(narf_lib::sync::IrqsEnabled).take() { w.wake(); }",
        "if let Some(w) = X.lock_nested(1).take() { w.wake(); }",
    ] {
        assert_eq!(lines(bad), [1usize], "{bad}");
    }
}

#[test]
fn a_lock_taken_again_is_found() {
    for bad in [
        "match QUEUE.lock().push(entry) { Ok(()) => {} Err(e) => { QUEUE.lock().clear() } }",
        "if let Some(v) = self.a.b.lock().get(0) { self.a.b.lock().len(); }",
        "if let Some(v) = self.a.b.lock().get(0) { self.a.b.lock_nested(1).len(); }",
        "if let Some(v) = self.get(1).lock().first() { v } else { self.get(1).lock().make() }",
        "if let Some(v) = crate::MAP.lock().iter().next() { crate::MAP.lock().x(v); }",
    ] {
        let found = findings(bad);
        assert_eq!(found.len(), 1, "{bad}");
        assert!(found[0].1.contains("takes it again"), "{bad}");
    }
}

#[test]
fn a_lock_that_is_needed_or_gone_is_left_alone() {
    for good in [
        // The body reads what the lock guards.
        "if let Some(v) = X.lock().as_mut() { v.push(1); }",
        "for entry in X.lock().iter() { entry.show(); }",
        "for entry in X.lock().iter().take(4) { entry.show(); }",
        "match *X.lock() { Some(ref v) => v.show(), None => {} }",
        // Nothing runs under it.
        "if let Some(v) = X.lock().take() { return Some(v); }",
        "match X.lock().pop() { Some(v) => Ok(v), None => Err(Error::Empty) }",
        // The lock was given back.
        "let v = X.lock().take(); if let Some(v) = v { v.close(); }",
        "if let Some(v) = { let v = X.lock().take(); v } { v.close(); }",
        "if let Some(v) = f(|| X.lock().take()) { v.close(); }",
        "if let Some(v) = f(a, move |b| X.lock().get(b)).clone() { v.close(); }",
        // Another lock, or another thing by the name.
        "if let Some(v) = vm.lock(range).take() { v.close(); }",
        "if let Some(v) = self.a.lock().get(0) { self.b.lock().add(v); }",
        "if let Some(v) = self.a.lock().get(0) { other.a.lock().add(v); }",
        "for node in node.lock().children.iter() { node.lock().show(); }",
        // Not code.
        "// if let Some(w) = X.lock().take() { w.wake(); }",
        "/* /* */ if let Some(w) = X.lock().take() { w.wake(); } */",
        "const S: &str = r#\"if let Some(w) = X.lock().take() { \"w\".wake(); }\"#;",
        "const S: &str = \"\\\"if let Some(w) = X.lock().take() { w.wake(); }\";",
        "impl<'a> Lock for X<'a> { fn f(c: char) -> bool { c == '{' || c == '\\'' } }",
        "fn f<F: for<'a> Fn(&'a u8)>(r#match: u8, c: u8) -> bool { r#match == b'\"' }",
    ] {
        assert!(lines(good).is_empty(), "{good}");
    }
}

#[test]
fn a_finding_names_the_line_of_the_head() {
    let text =
        "/* one\n two */\nconst S: &str = \"\n\";\nif let Some(w) =\n X.lock().take() { w(); }";
    assert_eq!(lines(text), [5usize]);
    assert_eq!(lines("fn f() { ( }"), [1usize]);
}

#[test]
fn no_lock_in_a_head_outlives_its_use() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("the crate is two levels below the root");
    let mut files = Vec::new();
    rust_sources(root, &mut files);
    let mut scanned = 0;
    let mut found = Vec::new();
    for file in &files {
        let bytes = std::fs::read(file).expect("a source file can be read");
        let text = String::from_utf8_lossy(&bytes);
        if !text.contains(".lock") {
            continue;
        }
        scanned += 1;
        let name = file.strip_prefix(root).unwrap_or(file).display();
        for (line, what) in findings(&text) {
            found.push(format!("{name}:{line}: {what}"));
        }
    }
    assert!(
        scanned > 100,
        "only {scanned} files with a lock found below {}",
        root.display()
    );
    assert!(
        found.is_empty(),
        "bind the value with its own `let` first, which gives the lock back \
         before the body runs:\n{}",
        found.join("\n")
    );
}
