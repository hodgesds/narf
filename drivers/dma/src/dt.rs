// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): drivers/dma/of-dma.c,
// Documentation/devicetree/bindings/dma/dma-common.yaml.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/dma/of-dma.c
// Linux kernel credits: see LICENSES.md.

//! Devicetree channel lookup: a consumer node's `dmas` /
//! `dma-names` pair resolved through the provider registered for
//! the specifier's phandle (`of_dma_request_slave_channel`).
//!
//! `dmas` is a list of `<&controller arg0 .. argN-1>` specifiers,
//! `N` taken from the controller node's `#dma-cells`. The entry
//! whose position matches the wanted name in `dma-names` is the
//! one used; a node without `dma-names` can still be asked by
//! index ([`request_index`]).

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

use crate::client::Channel;
use crate::engine;
use crate::types::DmaError;

/// One decoded `dmas` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmaSpec {
    /// Matching `dma-names` string, when the node has one.
    pub name: Option<String>,
    /// Controller phandle.
    pub phandle: u32,
    /// The `#dma-cells` argument cells.
    pub args: Vec<u32>,
}

/// The `#dma-cells` of the node carrying `phandle`.
fn dma_cells(blob: &[u8], phandle: u32) -> Option<u32> {
    let mut cells = None;
    fdt::for_phandle(blob, phandle, |_, props, _| {
        cells = fdt::prop_u32(props, "#dma-cells");
    });
    cells
}

/// Decode a consumer node's `dmas` and `dma-names` properties.
/// A specifier whose controller is missing or has no
/// `#dma-cells`, or a list that ends mid-specifier, is refused
/// with [`DmaError::BadSpecifier`] (as `of_parse_phandle_with_args`
/// stops the walk).
pub fn parse_dmas(blob: &[u8], props: fdt::PropIter<'_>) -> Result<Vec<DmaSpec>, DmaError> {
    let mut names: Vec<String> = Vec::new();
    fdt::prop_string_list(props, "dma-names", |s| names.push(String::from(s)));
    let Some((_, raw)) = props.into_iter().find(|(n, _)| *n == "dmas") else {
        return Ok(Vec::new());
    };
    if raw.len() % 4 != 0 {
        return Err(DmaError::BadSpecifier);
    }
    let cells: Vec<u32> = raw
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < cells.len() {
        let phandle = cells[i];
        let n = dma_cells(blob, phandle).ok_or(DmaError::BadSpecifier)? as usize;
        let args = cells
            .get(i + 1..i + 1 + n)
            .ok_or(DmaError::BadSpecifier)?
            .to_vec();
        out.push(DmaSpec {
            name: names.get(out.len()).cloned(),
            phandle,
            args,
        });
        i += 1 + n;
    }
    Ok(out)
}

/// Take, exclusively, the channel a specifier names: the provider
/// registered for its phandle decodes the argument cells
/// ([`crate::Provider::xlate`]); a specific channel is taken as
/// named, an any-channel answer takes the first free one; a
/// request line is applied before the channel is returned.
pub fn request_spec(spec: &DmaSpec) -> Result<Channel, DmaError> {
    let dev = engine::device_by_phandle(spec.phandle).ok_or(DmaError::NoChannel)?;
    let x = dev.provider.xlate(&spec.args)?;
    let chan = match x.channel {
        Some(ch) => crate::client::request_by_name(&dev.info().name, ch)?,
        None => {
            let name = dev.info().name.clone();
            crate::client::request_channel(
                crate::types::Caps::NONE,
                Some(&move |c: &crate::client::ChannelInfo<'_>| c.device == name),
            )?
        }
    };
    if let Some(req) = x.request {
        chan.set_request(req)?;
    }
    Ok(chan)
}

/// `dma_request_chan(dev, name)` for a devicetree consumer: the
/// `dmas` entry whose `dma-names` string is `name`.
pub fn request_named(
    blob: &[u8],
    props: fdt::PropIter<'_>,
    name: &str,
) -> Result<Channel, DmaError> {
    let specs = parse_dmas(blob, props)?;
    let spec = specs
        .iter()
        .find(|s| s.name.as_deref() == Some(name))
        .ok_or(DmaError::BadSpecifier)?;
    request_spec(spec)
}

/// The `index`th `dmas` entry, for nodes without `dma-names`.
pub fn request_index(
    blob: &[u8],
    props: fdt::PropIter<'_>,
    index: usize,
) -> Result<Channel, DmaError> {
    let specs = parse_dmas(blob, props)?;
    request_spec(specs.get(index).ok_or(DmaError::BadSpecifier)?)
}
