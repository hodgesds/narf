// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2009 Red Hat Inc, Steven Rostedt <srostedt@redhat.com>
// Linux sources for portions of this file:
// - kernel/trace/trace_events.c (GPL-2.0)
// - kernel/trace/trace_syscalls.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The text of an event's `format` file (f_show)
// and the fields and print formats of the system calls' events
// (syscall_enter_define_fields, __set_enter_print_fmt) are adapted from those
// files and computed from tables on demand.

//! What user space learns of an event: its id, its fields and how to print it.

use super::{syscalls, Field, Tp, COMMON_BYTES};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// A field with its place in the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The C type; of an array, that of an element.
    pub ty: &'static str,
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub signed: bool,
    /// Elements of an array, 0 for anything else.
    pub len: usize,
}

/// An event as its `format` file describes it.
#[derive(Clone, Debug)]
pub struct Format {
    pub id: u16,
    pub system: &'static str,
    pub name: String,
    /// The fields after the common ones.
    pub fields: Vec<Placed>,
    pub print_fmt: String,
}

/// `trace_define_common_fields`: type, name, offset, size, signed.
pub const COMMON_FIELDS: [(&str, &str, usize, usize, bool); 4] = [
    ("unsigned short", "common_type", 0, 2, false),
    ("unsigned char", "common_flags", 2, 1, false),
    ("unsigned char", "common_preempt_count", 3, 1, false),
    ("int", "common_pid", 4, 4, true),
];

/// Where C puts `fields` behind the common ones.
pub fn place(fields: &[Field]) -> Vec<Placed> {
    let mut end = COMMON_BYTES;
    fields
        .iter()
        .map(|field| {
            let offset = super::align_up(end, usize::from(field.align));
            end = offset + usize::from(field.size);
            Placed {
                ty: field.ty,
                name: String::from(field.name),
                offset,
                size: usize::from(field.size),
                signed: field.signed,
                len: usize::from(field.len),
            }
        })
        .collect()
}

/// The event `id`.
pub fn describe(id: u16) -> Option<Format> {
    if let Some(event) = Tp::of_id(id) {
        return Some(Format {
            id,
            system: event.system,
            name: String::from(event.name),
            fields: place(event.fields),
            print_fmt: String::from(event.print_fmt),
        });
    }
    syscalls::describe(id)
}

/// `(system, name)` of the event `id`, without its fields.
pub fn name_of(id: u16) -> Option<(&'static str, String)> {
    match Tp::of_id(id) {
        Some(event) => Some((event.system, String::from(event.name))),
        None => syscalls::name_of(id).map(|name| ("syscalls", name)),
    }
}

/// The event with this system and name.
pub fn find(system: &str, name: &str) -> Option<u16> {
    if system == "syscalls" {
        return syscalls::find(name);
    }
    super::EVENTS
        .iter()
        .position(|event| event.system == system && event.name == name)
        .map(|index| super::FIRST_ID + index as u16)
}

fn show_field(
    out: &mut String,
    ty: &str,
    name: &str,
    len: usize,
    (offset, size, signed): (usize, usize, bool),
) {
    // Writing to a String does not fail.
    let _ = write!(out, "\tfield:{ty} {name}");
    if len != 0 {
        let _ = write!(out, "[{len}]");
    }
    let _ = writeln!(
        out,
        ";\toffset:{offset};\tsize:{size};\tsigned:{};",
        u8::from(signed)
    );
}

impl Format {
    /// The text of `events/<system>/<event>/format`.
    pub fn text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "name: {}\nID: {}\nformat:", self.name, self.id);
        for (ty, name, offset, size, signed) in COMMON_FIELDS {
            show_field(&mut out, ty, name, 0, (offset, size, signed));
        }
        out.push('\n');
        for field in &self.fields {
            show_field(
                &mut out,
                field.ty,
                &field.name,
                field.len,
                (field.offset, field.size, field.signed),
            );
        }
        let _ = writeln!(out, "\nprint fmt: {}", self.print_fmt);
        out
    }

    /// `trace_event_get_offsets`: the end of the last field, up to which a
    /// program attached to the event may read its context.
    pub fn fields_end(&self) -> usize {
        self.fields
            .iter()
            .map(|field| field.offset + field.size)
            .max()
            .unwrap_or(COMMON_BYTES)
    }
}
