//! Parsers for all supported file formats.

use crate::engine::{Ctx, ParserFilter, Result};
use crate::vfs::Entry;

pub mod filestat;
pub mod shell_items;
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

pub fn all(filter: &ParserFilter) -> Vec<Parser> {
    let parsers = vec![signed("winreg", &[(0, b"regf")], winreg::parse)];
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
