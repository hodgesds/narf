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

/// `uvc_parse_standard_control`: the units and terminals of a camera. `None` if a
/// descriptor is too short for what it says.
fn entities(blob: &[u8]) -> Option<Vec<Entity<'_>>> {
    let mut found: Vec<Entity<'_>> = Vec::new();
    for descriptor in descriptors(blob) {
        if descriptor[1] != CS_INTERFACE {
            continue;
        }
        let kind = |at: usize| {
            Some(u16::from_le_bytes([
                *descriptor.get(at)?,
                descriptor[at + 1],
            ]))
        };
        let pins = |at: usize| {
            let count = usize::from(*descriptor.get(at)?);
            descriptor.get(at + 1..at + 1 + count)
        };
        let (kind, sources) = match descriptor[2] {
            VC_INPUT_TERMINAL => {
                descriptor.get(7)?;
                let kind = kind(4)?;
                if kind & 0x7f00 == 0 || kind & OUTPUT != 0 {
                    continue;
                }
                (kind, &[][..])
            }
            VC_OUTPUT_TERMINAL => {
                descriptor.get(8)?;
                let kind = kind(4)?;
                if kind & 0xff00 == 0 {
                    continue;
                }
                (kind | OUTPUT, &descriptor[7..8])
            }
            VC_SELECTOR_UNIT => (SELECTOR, pins(4)?),
            VC_PROCESSING_UNIT => {
                let size = usize::from(*descriptor.get(7)?);
                descriptor.get(8 + size)?;
                (PROCESSING, &descriptor[4..5])
            }
            VC_EXTENSION_UNIT => (EXTENSION, pins(21)?),
            _ => continue,
        };
        let id = match u16::from(descriptor[3]) {
            0 => INVALID,
            id if kind & OUTPUT != 0 && kind & TT_STREAMING != 0 => id | OUTPUT,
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
fn add(entities: &mut [Entity<'_>], chain: &mut Vec<usize>, at: usize) -> Result<(), NoChain> {
    let there = |kind: u16, several: bool| {
        let mut others = chain.iter().map(|other| &entities[*other]);
        others.any(|other| other.is(kind) && (!several || other.sources.len() != 1))
    };
    let entity = &entities[at];
    let fits = match entity.kind & !OUTPUT {
        EXTENSION => entity.sources.len() == 1,
        PROCESSING => !there(PROCESSING, false),
        // One with a single input selects nothing.
        SELECTOR => entity.sources.len() == 1 || !there(SELECTOR, true),
        ITT_VENDOR_SPECIFIC
        | ITT_CAMERA
        | ITT_MEDIA_TRANSPORT_INPUT
        | OTT_VENDOR_SPECIFIC
        | OTT_DISPLAY
        | OTT_MEDIA_TRANSPORT_OUTPUT
        | TT_STREAMING => true,
        _ => false,
    };
    if !fits {
        return Err(NoChain);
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
) -> Result<(), NoChain> {
    let id = entities[at].id;
    for next in 0..entities.len() {
        let mut sources = entities[next].sources.iter();
        if !sources.any(|source| u16::from(*source) == id) || Some(next) == previous {
            continue;
        }
        if entities[next].chained {
            return Err(NoChain);
        }
        match entities[next].kind & !OUTPUT {
            EXTENSION => {
                if entities[next].sources.len() != 1 {
                    return Err(NoChain);
                }
                if entities[at].is_output() {
                    // An output has none after it: the unit gets the same data.
                    let source = entities[at].sources[0];
                    if by_id(entities, source).is_none() {
                        continue;
                    }
                    entities[next].sources[0] = source;
                }
                join(entities, chain, next);
            }
            OTT_VENDOR_SPECIFIC | OTT_DISPLAY | OTT_MEDIA_TRANSPORT_OUTPUT | TT_STREAMING => {
                if entities[next].is_input() {
                    return Err(NoChain);
                }
                if !entities[at].is_output() {
                    join(entities, chain, next);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// `uvc_scan_chain_backward`: where entity `at` gets its data from. `None` at the
/// end of the chain, to which the inputs of a selector unit are added.
fn backward(
    entities: &mut [Entity<'_>],
    chain: &mut Vec<usize>,
    at: usize,
) -> Result<Option<usize>, NoChain> {
    let sources = entities[at].sources.clone();
    if entities[at].is(SELECTOR) && sources.len() != 1 {
        for source in sources {
            let term = by_id(entities, source).ok_or(NoChain)?;
            if !entities[term].is_input() || entities[term].chained {
                return Err(NoChain);
            }
            join(entities, chain, term);
            forward(entities, chain, term, Some(at))?;
        }
        return Ok(None);
    }
    match sources.first() {
        None | Some(0) => Ok(None),
        Some(source) => by_id(entities, *source).map(Some).ok_or(NoChain),
    }
}

/// `uvc_scan_chain`: the chain that ends at output `end`.
fn scan(entities: &mut [Entity<'_>], end: usize) -> Result<Vec<usize>, NoChain> {
    let mut chain = Vec::new();
    let (mut next, mut previous) = (Some(end), None);
    while let Some(at) = next {
        if entities[at].chained {
            return Err(NoChain);
        }
        add(entities, &mut chain, at)?;
        forward(entities, &mut chain, at, previous)?;
        next = backward(entities, &mut chain, at)?;
        previous = Some(at);
    }
    Ok(chain)
}

/// `uvc_scan_fallback`: with one input and one output, all units with one input
/// are between them, whatever they say of their sources.
fn fallback(entities: &mut [Entity<'_>]) -> Option<Vec<usize>> {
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
        add(entities, &mut chain, at).ok()?;
    }
    Some(chain)
}

/// `uvc_scan_device`.
fn chains(entities: &mut [Entity<'_>]) -> Vec<Vec<usize>> {
    let mut chains = Vec::new();
    for end in 0..entities.len() {
        if entities[end].is_output() && !entities[end].chained {
            chains.extend(scan(entities, end).ok());
        }
    }
    if chains.is_empty() {
        chains.extend(fallback(entities));
    }
    chains
}

/// An interface of the video class with its class-specific descriptors.
struct Interface {
    number: u8,
    subclass: u8,
    descriptors: Vec<u8>,
}

fn interfaces(config: &[u8]) -> Vec<Interface> {
    let mut found: Vec<Interface> = Vec::new();
    let mut inside = None;
    let mut rest = config;
    while let [len, kind, ..] = *rest {
        let Some((descriptor, next)) = rest.split_at_checked(usize::from(len)) else {
            break;
        };
        if len < 2 {
            break;
        }
        rest = next;
        match (kind, descriptor) {
            (0x04, &[_, _, number, _, _, class, subclass, ..]) => {
                let there = found.iter().position(|other| other.number == number);
                inside = match there {
                    _ if class != USB_CLASS_VIDEO => None,
                    None => {
                        found.push(Interface {
                            number,
                            subclass,
                            descriptors: Vec::new(),
                        });
                        Some(found.len() - 1)
                    }
                    there => there,
                };
            }
            (CS_INTERFACE, [_, _, _, ..]) => {
                if let Some(at) = inside {
                    found[at].descriptors.extend_from_slice(descriptor);
                }
            }
            _ => {}
        }
    }
    found
}

/// The nodes of the camera with the VideoControl descriptors `blob`, whose
/// VideoStreaming interfaces are `streaming`.
fn nodes(blob: &[u8], streaming: &[&Interface]) -> Vec<Stream> {
    let Some(mut entities) = entities(blob) else {
        return Vec::new();
    };
    let header = descriptors(blob).find(|d| d[2] == VC_HEADER);
    let mut out: Vec<Stream> = Vec::new();
    for chain in chains(&mut entities) {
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
    out
}

/// The cameras of a configuration, with what they stream. A camera whose
/// descriptors make no chain has its first VideoStreaming interface, with all
/// units.
pub fn cameras(config: &[u8]) -> Vec<Camera> {
    let all = interfaces(config);
    let of = |subclass: u8| all.iter().filter(move |other| other.subclass == subclass);
    let streaming = || of(USB_VIDEO_SUBCLASS_VIDEOSTREAMING);
    // The interfaces that the header of a VideoControl interface names.
    let named = |control: &Interface| {
        let header = descriptors(&control.descriptors).find(|d| d[2] == VC_HEADER);
        let count = header.and_then(|header| header.get(11).copied());
        let names = header.and_then(|h| h.get(12..12 + usize::from(count?)));
        names.unwrap_or_default().to_vec()
    };
    let controls = || of(USB_VIDEO_SUBCLASS_VIDEOCONTROL);
    let cameras = controls().map(|control| {
        let names = named(control);
        let of_name = |name: &u8| streaming().find(|other| other.number == *name);
        let own: Vec<&Interface> = names.iter().filter_map(of_name).collect();
        let mut streams = nodes(&control.descriptors, &own);
        if streams.is_empty() {
            let taken: Vec<u8> = controls().flat_map(named).collect();
            let free = |other: &&Interface| !taken.contains(&other.number);
            let first = own.first().copied().or_else(|| streaming().find(free));
            streams.extend(first.map(|first| Stream {
                interface: first.number,
                descriptors: first.descriptors.clone(),
                chain: control.descriptors.clone(),
            }));
        }
        Camera {
            control: control.number,
            descriptors: control.descriptors.clone(),
            streams,
        }
    });
    cameras.collect()
}
