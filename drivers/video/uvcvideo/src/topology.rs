// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which cameras a configuration has, and which nodes each of them gets.
//!
//! A camera is a VideoControl interface. Its units and terminals make chains, from
//! an input to one or more outputs, and each output that streams has a
//! VideoStreaming interface, which becomes a node with the controls of its chain.
//!
//! Linux reference: `drivers/media/usb/uvc/uvc_driver.c` of v7.4
//! (`uvc_parse_standard_control`, `uvc_scan_device`, `uvc_scan_chain`,
//! `uvc_scan_fallback`, `uvc_register_terms`).

use alloc::vec::Vec;
use core::fmt;

use super::story::{Known, Listener, Story};
use super::streaming::{parse_streaming_descriptors, PixelFmt, StreamFormat};

use super::descriptor::{
    CS_INTERFACE, ITT_CAMERA, ITT_MEDIA_TRANSPORT_INPUT, ITT_VENDOR_SPECIFIC, OTT_DISPLAY,
    OTT_MEDIA_TRANSPORT_OUTPUT, OTT_VENDOR_SPECIFIC, TT_STREAMING, USB_CLASS_VIDEO,
    USB_VIDEO_SUBCLASS_VIDEOCONTROL, USB_VIDEO_SUBCLASS_VIDEOSTREAMING, VC_EXTENSION_UNIT,
    VC_HEADER, VC_INPUT_TERMINAL, VC_OUTPUT_TERMINAL, VC_PROCESSING_UNIT, VC_SELECTOR_UNIT,
    VS_INPUT_HEADER,
};

/// One camera of a configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Camera {
    /// `bInterfaceNumber` of its VideoControl interface.
    pub control: u8,
    /// The class-specific descriptors of that interface.
    pub descriptors: Vec<u8>,
    /// What it streams, in the order in which Linux registers the nodes.
    pub streams: Vec<Stream>,
}

impl Camera {
    /// The streams that have a node, with their formats. `None` if one of them has formats and
    /// none that is known: the camera is not used then (`uvc_video_init`). A stream that
    /// describes no format is not one of the camera's (`uvc_parse_streaming`, which does not
    /// count a stream-based one either).
    pub fn usable_streams(&self) -> Option<Vec<(&Stream, Vec<StreamFormat>)>> {
        let mut usable = Vec::new();
        for stream in &self.streams {
            let formats = parse_streaming_descriptors(&stream.descriptors).unwrap_or_default();
            let counts = |format: &StreamFormat| format.pixel_fmt != PixelFmt::StreamBased;
            if !formats.iter().any(counts) {
                continue;
            }
            let known = |format: &StreamFormat| {
                format.pixel_fmt.v4l2_fourcc().is_some() && !format.frames.is_empty()
            };
            if !formats.iter().any(known) {
                return None;
            }
            usable.push((stream, formats));
        }
        Some(usable)
    }
}

/// One node of a camera.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    /// `bInterfaceNumber` of its VideoStreaming interface.
    pub interface: u8,
    /// The class-specific descriptors of that interface.
    pub descriptors: Vec<u8>,
    /// The descriptors of the units and terminals of its chain, from the output
    /// to the input, after the header of the VideoControl interface.
    pub chain: Vec<u8>,
}

impl Stream {
    /// `uvc_input_has_button`: the camera has a button, and leaves it to the host
    /// what that does.
    pub fn has_button(&self) -> bool {
        matches!(
            self.descriptors[..],
            [
                _,
                CS_INTERFACE,
                VS_INPUT_HEADER,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                1,
                1,
                ..
            ]
        )
    }
}

/// Bit 15 of the type of an output terminal, and of its id, which has a space of
/// its own (`UVC_TERM_OUTPUT`).
const OUTPUT: u16 = 0x8000;
/// The id of an entity that has none, or that of another
/// (`UVC_INVALID_ENTITY_ID`).
const INVALID: u16 = 0xffff;

/// The subtypes of units are their types, which are below those of terminals.
const SELECTOR: u16 = VC_SELECTOR_UNIT as u16;
const PROCESSING: u16 = VC_PROCESSING_UNIT as u16;
const EXTENSION: u16 = VC_EXTENSION_UNIT as u16;

/// The entities cannot be a chain.
#[derive(Debug, PartialEq, Eq)]
struct NoChain;

/// A unit or a terminal.
#[derive(Debug)]
struct Entity<'a> {
    id: u16,
    kind: u16,
    sources: Vec<u8>,
    descriptor: &'a [u8],
    /// It is part of a chain, or was of one that came to nothing.
    chained: bool,
}

impl Entity<'_> {
    /// `UVC_ENTITY_TYPE`.
    fn is(&self, kind: u16) -> bool {
        self.kind & !OUTPUT == kind
    }

    fn is_input(&self) -> bool {
        self.kind & 0xff00 != 0 && self.kind & OUTPUT == 0
    }

    fn is_output(&self) -> bool {
        self.kind & OUTPUT != 0
    }
}

/// The descriptors of `blob`, up to one that does not fit.
fn descriptors(mut blob: &[u8]) -> impl Iterator<Item = &[u8]> {
    core::iter::from_fn(move || {
        let len = usize::from(*blob.first()?);
        let (descriptor, rest) = blob.split_at_checked(len.max(3))?;
        blob = rest;
        (len >= 3).then_some(descriptor)
    })
}

/// How long a descriptor of a VideoControl interface is at least with what it says of
/// itself, and its name, for a camera of UVC `version`. `None` for one of no kind that is
/// known.
fn least(descriptor: &[u8], version: u16) -> Option<(usize, &'static str)> {
    let byte = |at: usize| usize::from(descriptor.get(at).copied().unwrap_or(0));
    let len = descriptor.len();
    Some(match descriptor[2] {
        VC_HEADER => (12 + byte(11), "HEADER"),
        VC_INPUT_TERMINAL => {
            let len = match u16::from_le_bytes([byte(4) as u8, byte(5) as u8]) {
                ITT_CAMERA => 15 + byte(14),
                ITT_MEDIA_TRANSPORT_INPUT => 10 + byte(8) + byte(9 + byte(8)),
                _ => 8,
            };
            (len, "INPUT_TERMINAL")
        }
        VC_OUTPUT_TERMINAL => (9, "OUTPUT_TERMINAL"),
        VC_SELECTOR_UNIT => (6 + byte(4), "SELECTOR_UNIT"),
        VC_PROCESSING_UNIT => {
            // `bmVideoStandards` came with UVC 1.1.
            let fixed = if version >= 0x0110 { 10 } else { 9 };
            let size = if len >= 8 { byte(7) } else { 0 };
            (fixed + size, "PROCESSING_UNIT")
        }
        VC_EXTENSION_UNIT => {
            let sources = byte(21);
            (24 + sources + byte(22 + sources), "EXTENSION_UNIT")
        }
        _ => return None,
    })
}

/// `uvc_parse_standard_control`: the units and terminals of the camera with VideoControl
/// interface `control`. `None` if a descriptor is too short for what it says.
fn entities<'b>(blob: &'b [u8], control: u8, story: &mut Story<'_>) -> Option<Vec<Entity<'b>>> {
    let device = story.device();
    let mut found: Vec<Entity<'b>> = Vec::new();
    let mut version = 0;
    for descriptor in descriptors(blob) {
        if descriptor[1] != CS_INTERFACE {
            continue;
        }
        let Some((least, name)) = least(descriptor, version) else {
            story.descr(format_args!(
                "Found an unknown CS_INTERFACE descriptor ({})",
                descriptor[2]
            ));
            continue;
        };
        let is_input = descriptor[2] == VC_INPUT_TERMINAL;
        let kind = match *descriptor {
            [_, _, VC_INPUT_TERMINAL | VC_OUTPUT_TERMINAL, _, low, high, ..] => {
                u16::from_le_bytes([low, high])
            }
            _ => 0,
        };
        // An input terminal of a type that there is none of is looked at no further.
        let shortest = if is_input { 8 } else { least };
        let no_type = match descriptor[2] {
            VC_INPUT_TERMINAL => kind & 0x7f00 == 0 || kind & OUTPUT != 0,
            VC_OUTPUT_TERMINAL => kind & 0xff00 == 0,
            _ => false,
        };
        let short = descriptor.len() < shortest;
        if no_type && !short {
            story.descr(format_args!(
                "device {device} videocontrol interface {control} {name} {} has invalid type \
                 0x{kind:04x}, skipping",
                descriptor[3]
            ));
            continue;
        }
        if short || descriptor.len() < least {
            story.descr(format_args!(
                "device {device} videocontrol interface {control} {name} error"
            ));
            return None;
        }
        let pins = |at: usize| {
            let count = usize::from(*descriptor.get(at)?);
            descriptor.get(at + 1..at + 1 + count)
        };
        let (kind, sources) = match descriptor[2] {
            VC_INPUT_TERMINAL => (kind, &[][..]),
            VC_OUTPUT_TERMINAL => (kind | OUTPUT, &descriptor[7..8]),
            VC_SELECTOR_UNIT => (SELECTOR, pins(4)?),
            VC_PROCESSING_UNIT => (PROCESSING, &descriptor[4..5]),
            VC_EXTENSION_UNIT => (EXTENSION, pins(21)?),
            // The header.
            _ => {
                version = u16::from_le_bytes([descriptor[3], descriptor[4]]);
                continue;
            }
        };
        let id = match u16::from(descriptor[3]) {
            id if kind & OUTPUT != 0 && kind & TT_STREAMING != 0 => id | OUTPUT,
            0 => INVALID,
            id => id,
        };
        let taken = found.iter().any(|other| other.id == id);
        found.push(Entity {
            id: if taken { INVALID } else { id },
            kind,
            sources: sources.to_vec(),
            descriptor,
            chained: false,
        });
    }
    Some(found)
}

/// The entity with `id`.
fn by_id(entities: &[Entity<'_>], id: u8) -> Option<usize> {
    entities.iter().position(|other| other.id == u16::from(id))
}

/// `uvc_scan_chain_entity`: add entity `at` to `chain`, if it can be in it.
fn add(
    entities: &mut [Entity<'_>],
    chain: &mut Vec<usize>,
    at: usize,
    story: &mut Story<'_>,
) -> Result<(), NoChain> {
    let there = |kind: u16, several: bool| {
        let mut others = chain.iter().map(|other| &entities[*other]);
        others.any(|other| other.is(kind) && (!several || other.sources.len() != 1))
    };
    let entity = &entities[at];
    let id = entity.id;
    match entity.kind & !OUTPUT {
        EXTENSION => {
            story.go_on(format_args!(" <- XU {id}"));
            if entity.sources.len() != 1 {
                story.descr(format_args!(
                    "Extension unit {id} has more than 1 input pin"
                ));
                return Err(NoChain);
            }
        }
        PROCESSING => {
            story.go_on(format_args!(" <- PU {id}"));
            if there(PROCESSING, false) {
                story.descr(format_args!("Found multiple Processing Units in chain"));
                return Err(NoChain);
            }
        }
        SELECTOR => {
            story.go_on(format_args!(" <- SU {id}"));
            // One with a single input selects nothing.
            if entity.sources.len() != 1 && there(SELECTOR, true) {
                story.descr(format_args!("Found multiple Selector Units in chain"));
                return Err(NoChain);
            }
        }
        OTT_VENDOR_SPECIFIC | OTT_DISPLAY | OTT_MEDIA_TRANSPORT_OUTPUT => {
            story.go_on(format_args!(" OT {id}"));
        }
        TT_STREAMING if entity.is_output() => story.go_on(format_args!(" OT {id}")),
        ITT_VENDOR_SPECIFIC | ITT_CAMERA | ITT_MEDIA_TRANSPORT_INPUT | TT_STREAMING => {
            story.go_on(format_args!(" <- IT {id}"));
            story.end_line();
        }
        kind => {
            story.descr(format_args!(
                "Unsupported entity type 0x{kind:04x} found in chain"
            ));
            return Err(NoChain);
        }
    }
    join(entities, chain, at);
    Ok(())
}

fn join(entities: &mut [Entity<'_>], chain: &mut Vec<usize>, at: usize) {
    entities[at].chained = true;
    chain.push(at);
}

/// `uvc_scan_chain_forward`: add what gets its data from entity `at` besides
/// `previous`.
fn forward(
    entities: &mut [Entity<'_>],
    chain: &mut Vec<usize>,
    at: usize,
    previous: Option<usize>,
    story: &mut Story<'_>,
) -> Result<(), NoChain> {
    let id = entities[at].id;
    let mut found = false;
    for next in 0..entities.len() {
        let mut sources = entities[next].sources.iter();
        if !sources.any(|source| u16::from(*source) == id) || Some(next) == previous {
            continue;
        }
        let other = entities[next].id;
        if entities[next].chained {
            return Err(again(other, story));
        }
        let begin = if found { "" } else { " (->" };
        match entities[next].kind & !OUTPUT {
            EXTENSION => {
                if entities[next].sources.len() != 1 {
                    story.descr(format_args!(
                        "Extension unit {other} has more than 1 input pin"
                    ));
                    return Err(NoChain);
                }
                if entities[at].is_output() {
                    // An output has none after it: the unit gets the same data.
                    let source = entities[at].sources[0];
                    if by_id(entities, source).is_none() {
                        story.descr(format_args!(
                            "Can't connect extension unit {other} in chain"
                        ));
                        continue;
                    }
                    entities[next].sources[0] = source;
                }
                join(entities, chain, next);
                story.go_on(format_args!("{begin} XU {other}"));
                found = true;
            }
            OTT_VENDOR_SPECIFIC | OTT_DISPLAY | OTT_MEDIA_TRANSPORT_OUTPUT | TT_STREAMING => {
                if entities[next].is_input() {
                    story.descr(format_args!("Unsupported input terminal {other}"));
                    return Err(NoChain);
                }
                if entities[at].is_output() {
                    story.descr(format_args!(
                        "Unsupported connection between output terminals {id} and {other}"
                    ));
                    continue;
                }
                join(entities, chain, next);
                story.go_on(format_args!("{begin} OT {other}"));
                found = true;
            }
            _ => {}
        }
    }
    if found {
        story.go_on(format_args!(")"));
    }
    Ok(())
}

/// Entity `id` cannot be in a chain twice, nor in two.
fn again(id: u16, story: &mut Story<'_>) -> NoChain {
    story.descr(format_args!(
        "Found reference to entity {id} already in chain"
    ));
    NoChain
}

/// `uvc_scan_chain_backward`: where entity `at` gets its data from. `None` at the
/// end of the chain, to which the inputs of a selector unit are added.
fn backward(
    entities: &mut [Entity<'_>],
    chain: &mut Vec<usize>,
    at: usize,
    story: &mut Story<'_>,
) -> Result<Option<usize>, NoChain> {
    let sources = entities[at].sources.clone();
    if entities[at].is(SELECTOR) && sources.len() != 1 {
        story.go_on(format_args!(" <- IT"));
        for (input, source) in sources.into_iter().enumerate() {
            let term = by_id(entities, source).filter(|term| entities[*term].is_input());
            let Some(term) = term else {
                story.descr(format_args!(
                    "Selector unit {} input {input} isn't connected to an input terminal",
                    entities[at].id
                ));
                return Err(NoChain);
            };
            if entities[term].chained {
                return Err(again(entities[term].id, story));
            }
            story.go_on(format_args!(" {}", entities[term].id));
            join(entities, chain, term);
            // What is wrong there does not matter to the chain.
            let _ = forward(entities, chain, term, Some(at), story);
        }
        story.end_line();
        return Ok(None);
    }
    match sources.first() {
        None | Some(0) => Ok(None),
        Some(source) => {
            let found = by_id(entities, *source);
            if found.is_none() {
                story.descr(format_args!("Found reference to unknown entity {source}"));
            }
            found.map(Some).ok_or(NoChain)
        }
    }
}

/// `uvc_scan_chain`: the chain that ends at output `end`.
fn scan(
    entities: &mut [Entity<'_>],
    end: usize,
    story: &mut Story<'_>,
) -> Result<Vec<usize>, NoChain> {
    story.go_on(format_args!("Scanning UVC chain:"));
    let mut chain = Vec::new();
    let (mut next, mut previous) = (Some(end), None);
    while let Some(at) = next {
        if entities[at].chained {
            return Err(again(entities[at].id, story));
        }
        add(entities, &mut chain, at, story)?;
        forward(entities, &mut chain, at, previous, story)?;
        next = backward(entities, &mut chain, at, story)?;
        previous = Some(at);
    }
    Ok(chain)
}

/// `uvc_scan_fallback`: with one input and one output, all units with one input
/// are between them, whatever they say of their sources.
fn fallback(entities: &mut [Entity<'_>], story: &mut Story<'_>) -> Option<Vec<usize>> {
    let only = |is: fn(&Entity<'_>) -> bool| {
        let mut all = (0..entities.len()).filter(|at| is(&entities[*at]));
        all.next().filter(|_| all.next().is_none())
    };
    let (input, output) = (only(|e| e.is_input())?, only(|e| e.is_output())?);
    let units = (0..entities.len()).rev().filter(|at| {
        let unit = &entities[*at];
        (unit.is(PROCESSING) || unit.is(EXTENSION)) && unit.sources.len() == 1
    });
    let mut order = alloc::vec![output];
    order.extend(units);
    order.push(input);
    let mut chain = Vec::new();
    for at in order {
        add(entities, &mut chain, at, story).ok()?;
    }
    let ends = Ends(entities, &chain);
    story.probe(format_args!(
        "Found a video chain by fallback heuristic ({ends})"
    ));
    Some(chain)
}

/// `uvc_print_chain`: the ids of the inputs and outputs of a chain, up to three of each.
struct Ends<'e>(&'e [Entity<'e>], &'e [usize]);

impl fmt::Display for Ends<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (output, before) in [(false, ""), (true, " -> ")] {
            f.write_str(before)?;
            let all = self.1.iter().filter_map(|at| self.0.get(*at));
            let ends = all.filter(|e| if output { e.is_output() } else { e.is_input() });
            for (count, end) in ends.take(4).enumerate() {
                let comma = if count == 0 { "" } else { "," };
                match count {
                    3 => write!(f, "{comma}...")?,
                    _ => write!(f, "{comma}{}", end.id)?,
                }
            }
        }
        Ok(())
    }
}

/// `uvc_scan_device`.
fn chains(entities: &mut [Entity<'_>], story: &mut Story<'_>) -> Vec<Vec<usize>> {
    let mut chains = Vec::new();
    for end in 0..entities.len() {
        if entities[end].is_output() && !entities[end].chained {
            let chain = scan(entities, end, story);
            story.end_line();
            if let Ok(chain) = &chain {
                let ends = Ends(entities, chain);
                story.probe(format_args!("Found a valid video chain ({ends})"));
            }
            chains.extend(chain.ok());
        }
    }
    if chains.is_empty() {
        chains.extend(fallback(entities, story));
        story.end_line();
    }
    chains
}

/// An interface of the video class, in its first setting.
struct Interface {
    number: u8,
    subclass: u8,
    /// Its class-specific descriptors, as far as they are looked at.
    descriptors: Vec<u8>,
    /// The bytes behind them that no parser of a VideoStreaming interface gets to.
    left: usize,
    /// It has none of its own, and they are those of this endpoint.
    endpoint: Option<usize>,
    /// A descriptor among those of a VideoControl interface is shorter than any can be.
    broken: bool,
}

impl Interface {
    /// `extra` has what follows the interface descriptor, and then what follows each of its
    /// endpoints (`usb_host_interface::extra`, `usb_host_endpoint::extra`).
    fn new(number: u8, subclass: u8, extra: &[Vec<u8>]) -> Self {
        let mut this = Interface {
            number,
            subclass,
            descriptors: Vec::new(),
            left: 0,
            endpoint: None,
            broken: false,
        };
        let Some((own, endpoints)) = extra.split_first() else {
            return this;
        };
        if subclass == USB_VIDEO_SUBCLASS_VIDEOSTREAMING {
            this.look_at_stream(own, endpoints);
        } else {
            this.look_at_control(own);
        }
        this
    }

    /// `uvc_parse_control`: those of the class count, whatever is between them.
    fn look_at_control(&mut self, mut rest: &[u8]) {
        while let [len, kind, _, ..] = *rest {
            let Some((descriptor, next)) = rest.split_at_checked(usize::from(len).max(1)) else {
                break;
            };
            if len < 3 {
                self.broken = true;
                break;
            }
            if kind == CS_INTERFACE {
                self.descriptors.extend_from_slice(descriptor);
            }
            rest = next;
        }
    }

    /// `uvc_parse_streaming`: the first ones of the class that follow each other. The Pico
    /// iMage webcam has them behind its endpoint.
    fn look_at_stream(&mut self, own: &[u8], endpoints: &[Vec<u8>]) {
        let mut rest = own;
        if own.is_empty() {
            let is_class = |extra: &Vec<u8>| matches!(extra[..], [_, CS_INTERFACE, _, ..]);
            self.endpoint = endpoints.iter().position(is_class);
            rest = self.endpoint.map_or(own, |at| &endpoints[at]);
        }
        while let [len, kind, _, ..] = *rest {
            let Some((descriptor, next)) = rest.split_at_checked(usize::from(len).max(1)) else {
                break;
            };
            if kind == CS_INTERFACE && len >= 3 {
                self.descriptors.extend_from_slice(descriptor);
            } else if !self.descriptors.is_empty() {
                break;
            }
            rest = next;
        }
        self.left = if self.descriptors.is_empty() {
            0
        } else {
            rest.len()
        };
    }
}

fn interfaces(config: &[u8]) -> Vec<Interface> {
    // The number and the subclass of each, and what follows it and its endpoints.
    let mut found: Vec<(u8, u8, Vec<Vec<u8>>)> = Vec::new();
    let mut seen = Vec::new();
    let mut inside = false;
    let mut rest = config;
    while let [len, kind, ..] = *rest {
        if len < 2 {
            break;
        }
        let Some((descriptor, next)) = rest.split_at_checked(usize::from(len)) else {
            break;
        };
        rest = next;
        if let (0x04, &[_, _, number, _, _, class, subclass, ..]) = (kind, descriptor) {
            inside = class == USB_CLASS_VIDEO && !seen.contains(&number);
            seen.push(number);
            if inside {
                found.push((number, subclass, alloc::vec![Vec::new()]));
            }
        } else if let Some((_, _, extra)) = found.last_mut().filter(|_| inside) {
            if kind == 0x05 {
                extra.push(Vec::new());
            } else if let Some(last) = extra.last_mut() {
                last.extend_from_slice(descriptor);
            }
        }
    }
    let found = found.iter();
    found
        .map(|(number, subclass, extra)| Interface::new(*number, *subclass, extra))
        .collect()
}

/// The nodes of the camera with the VideoControl interface `control`, whose
/// VideoStreaming interfaces are `streaming`. `None` if its descriptors make no chain.
fn nodes(
    control: &Interface,
    streaming: &[&Interface],
    story: &mut Story<'_>,
) -> Option<Vec<Stream>> {
    let blob = &control.descriptors[..];
    let entities = entities(blob, control.number, story);
    let Some(mut entities) = entities.filter(|_| !control.broken) else {
        story.probe(format_args!("Unable to parse UVC descriptors"));
        return None;
    };
    story.status();
    let header = descriptors(blob).find(|d| d[2] == VC_HEADER);
    let mut out: Vec<Stream> = Vec::new();
    let chains = chains(&mut entities, story);
    if chains.is_empty() {
        return None;
    }
    for chain in chains {
        let mut all = header.unwrap_or_default().to_vec();
        for at in &chain {
            let entity = &entities[*at];
            if !entity.is(SELECTOR) || entity.sources.len() != 1 {
                all.extend_from_slice(entity.descriptor);
            }
        }
        // `uvc_register_terms`
        let ends = chain.iter().map(|at| &entities[*at]);
        for end in ends.filter(|end| end.is(TT_STREAMING) && end.is_output()) {
            let link = end.descriptor[3];
            let of_end = |interface: &&&Interface| {
                matches!(interface.descriptors[..],
                    [_, CS_INTERFACE, VS_INPUT_HEADER, _, _, _, _, _, to, ..] if to == link)
            };
            let Some(interface) = streaming.iter().find(of_end) else {
                continue;
            };
            if out.iter().any(|other| other.interface == interface.number) {
                continue;
            }
            out.push(Stream {
                interface: interface.number,
                descriptors: interface.descriptors.clone(),
                chain: all.clone(),
            });
        }
    }
    Some(out)
}

/// The cameras of a configuration, with what they stream. One whose descriptors
/// make no chain streams nothing.
pub fn cameras(config: &[u8]) -> Vec<Camera> {
    look(config, None, &mut Story::default())
}

/// [`cameras`], with `listener` told of what is in the descriptors of the camera with the
/// VideoControl interface `control`, and of what is wrong with them.
pub fn tell_camera(config: &[u8], control: u8, camera: Known, listener: Listener<'_>) {
    look(config, Some(control), &mut Story::of(camera, listener));
}

/// The subclass of the interface `number`, of whatever class.
fn subclass(mut config: &[u8], number: u8) -> Option<u8> {
    while let [len, kind, ..] = *config {
        if len < 2 {
            break;
        }
        let (descriptor, rest) = config.split_at_checked(usize::from(len))?;
        if let (0x04, [_, _, other, _, _, _, subclass, ..]) = (kind, descriptor) {
            if *other == number {
                return Some(*subclass);
            }
        }
        config = rest;
    }
    None
}

/// `uvc_parse_standard_control` for the header of a camera: those of the interfaces `names`
/// that it streams from. None of them is in `claimed`, which has those of the cameras before
/// it, and now its own.
fn claim<'i>(
    config: &[u8],
    names: &[u8],
    streaming: &[&'i Interface],
    claimed: &mut Vec<u8>,
    story: &mut Story<'_>,
) -> Vec<&'i Interface> {
    let device = story.device();
    let mut own = Vec::new();
    for (place, name) in names.iter().enumerate() {
        match subclass(config, *name) {
            None => story.descr(format_args!(
                "device {device} interface {place} doesn't exists"
            )),
            Some(USB_VIDEO_SUBCLASS_VIDEOSTREAMING) if claimed.contains(name) => {
                story.descr(format_args!(
                    "device {device} interface {name} is already claimed"
                ));
            }
            Some(USB_VIDEO_SUBCLASS_VIDEOSTREAMING) => {
                claimed.push(*name);
                let mut all = streaming.iter().copied();
                if let Some(interface) = all.find(|other| other.number == *name) {
                    if let Some(endpoint) = interface.endpoint {
                        story.descr(format_args!("trying extra data from endpoint {endpoint}"));
                    }
                    story.formats(*name, &interface.descriptors, interface.left);
                    own.push(interface);
                }
            }
            Some(_) => story.descr(format_args!(
                "device {device} interface {name} isn't a video streaming interface"
            )),
        }
    }
    own
}

/// The cameras of `config`, with `story` told of the one with the VideoControl interface
/// `heard`, or of all.
fn look(config: &[u8], heard: Option<u8>, story: &mut Story<'_>) -> Vec<Camera> {
    let all = interfaces(config);
    let mut claimed = Vec::new();
    let of = |subclass: u8| all.iter().filter(move |other| other.subclass == subclass);
    let streaming: Vec<&Interface> = of(USB_VIDEO_SUBCLASS_VIDEOSTREAMING).collect();
    // The interfaces that the header of a VideoControl interface names.
    let named = |control: &Interface| {
        let header = descriptors(&control.descriptors).find(|d| d[2] == VC_HEADER);
        let count = header.and_then(|header| header.get(11).copied());
        let names = header.and_then(|h| h.get(12..12 + usize::from(count?)));
        names.unwrap_or_default().to_vec()
    };
    let mut cameras = Vec::new();
    for control in of(USB_VIDEO_SUBCLASS_VIDEOCONTROL) {
        let mut silence = Story::default();
        let story = match heard {
            Some(heard) if heard != control.number => &mut silence,
            _ => &mut *story,
        };
        let before = claimed.len();
        let own = claim(config, &named(control), &streaming, &mut claimed, story);
        let streams = nodes(control, &own, story);
        if streams.is_none() {
            // It lets go of them (`uvc_delete`).
            claimed.truncate(before);
        }
        cameras.push(Camera {
            control: control.number,
            descriptors: control.descriptors.clone(),
            streams: streams.unwrap_or_default(),
        });
    }
    cameras
}
