//! Parsers for all supported file formats.

use crate::bytes::{guid, Bytes};
use crate::datetime::{Dt, Kind};
use crate::engine::{Ctx, ParserFilter, Result};
use crate::value::EventData;
use crate::vfs::Entry;

pub mod filestat;
pub mod mft;
pub mod prefetch;
pub mod shell_items;
pub mod winevt;
pub mod winevtx;
pub mod winreg;

/// A parser and the signatures of the files it supports.
pub struct Parser {
    pub name: &'static str,
    /// Offset and pattern; negative offsets are relative to the end of the file.
    /// Parsers without signatures are tried on every file that is left.
    pub signatures: &'static [(i64, &'static [u8])],
    /// Also try the parser when none of the signatures matched.
    pub always_try: bool,
    pub parse: fn(&Ctx) -> Result<()>,
}

const fn signed(
    name: &'static str,
    signatures: &'static [(i64, &'static [u8])],
    parse: fn(&Ctx) -> Result<()>,
) -> Parser {
    Parser { name, signatures, always_try: false, parse }
}

/// A parser that determines by itself if it supports a file.
const fn tried(name: &'static str, parse: fn(&Ctx) -> Result<()>) -> Parser {
    Parser { name, signatures: &[], always_try: true, parse }
}

pub fn all(filter: &ParserFilter) -> Vec<Parser> {
    let parsers = vec![
        signed("mft", &[(0, b"FILE")], mft::parse),
        signed("prefetch", &[(4, b"SCCA"), (0, b"MAM\x04")], prefetch::parse),
        signed("winevt", &[(4, b"LfLe")], winevt::parse),
        signed("winevtx", &[(0, b"ElfFile\0")], winevtx::parse),
        signed("winreg", &[(0, b"regf")], winreg::parse),
        tried("usnjrnl", mft::parse_usnjrnl),
    ];
    parsers.into_iter().filter(|p| filter.enabled(p.name)).collect()
}

/// Names of all parsers and plugins.
pub fn names() -> Vec<String> {
    all(&ParserFilter::default()).iter().map(|p| p.name.to_owned()).collect()
}

/// Tests for files whose contents are handled elsewhere or never parsed.
pub fn skip_content(_entry: &Entry) -> bool {
    false
}

/// Produces the creation time and MAC address of a version 1 UUID in a droid.
pub fn distributed_link_tracking(ctx: &Ctx, parser: &str, identifier: &[u8], origin: &str) {
    let Ok(d) = identifier.array::<16>(0) else { return };
    if d[7] >> 4 != 1 || d[8] & 0xc0 != 0x80 {
        return;
    }
    let time = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7] & 0x0f]);
    let mac_address: Vec<String> = d[10..].iter().map(|b| format!("{:02x}", b)).collect();
    ctx.emit(
        parser,
        EventData::new("windows:distributed_link_tracking:creation")
            .with("creation_time", Dt::int(Kind::Uuid, time))
            .with("mac_address", mac_address.join(":"))
            .with("origin", origin)
            .with("uuid", guid(&d)),
    );
}
