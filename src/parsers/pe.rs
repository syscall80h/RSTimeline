//! Portable Executable (PE) files.

use std::collections::HashMap;
use std::sync::OnceLock;

use md5::{Digest, Md5};

use crate::bytes::{ascii, hex};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::pe::{Import, PeFile, Symbol};
use crate::value::EventData;

const NAME: &str = "pe";
const SYSTEM_LIBRARIES: [&[u8]; 5] = [b"ntoskrnl.exe", b"hal.dll", b"ndis.sys", b"bootvid.dll", b"kdcom.dll"];

/// Names of symbols that are commonly imported by ordinal.
fn ordinal_name(library: &str, ordinal: u16) -> Option<&'static str> {
    static NAMES: OnceLock<HashMap<(&str, u16), &str>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let lines = include_str!("../../data/ordinals.txt").lines();
        lines
            .filter_map(|line| {
                let mut fields = line.split(' ');
                Some(((fields.next()?, fields.next()?.parse().ok()?), fields.next()?))
            })
            .collect()
    });
    names.get(&(library, ordinal)).copied()
}

/// Hash of the names of the imported libraries and symbols.
fn import_hash(imports: &[Import]) -> Option<String> {
    let mut names = Vec::new();
    for import in imports {
        let library = ascii(import.library).to_lowercase();
        let stem = match library.rsplit_once('.') {
            Some((stem, "ocx" | "sys" | "dll")) => stem,
            _ => &library,
        };
        for symbol in &import.symbols {
            let name = match symbol {
                Symbol::Name(name) => ascii(name).to_lowercase(),
                Symbol::Ordinal(ordinal) => match ordinal_name(&library, *ordinal) {
                    Some(name) => name.to_lowercase(),
                    None => format!("ord{}", ordinal),
                },
            };
            names.push(format!("{}.{}", stem, name));
        }
    }
    (!imports.is_empty()).then(|| hex(&Md5::digest(names.join(","))))
}

fn is_driver(file: &PeFile, imports: &[Import]) -> bool {
    let is_native = matches!(file.subsystem, 1 | 8);
    !imports.is_empty()
        && (imports.iter().any(|i| SYSTEM_LIBRARIES.contains(&i.library.to_ascii_lowercase().as_slice()))
            || is_native && file.sections.iter().any(|s| {
                matches!(s.name.to_ascii_lowercase().as_slice(), b"page\0\0\0\0" | b"paged\0\0\0")
            }))
}

fn time(timestamp: u32) -> Option<Dt> {
    (timestamp != 0).then(|| Dt::posix(timestamp))
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let file = PeFile::open(ctx.data).map_err(|_| Error::WrongParser)?;
    let imports = file.imports();
    let pe_type = if file.characteristics & 0x2000 != 0 {
        "Dynamic Link Library (DLL)"
    } else if is_driver(&file, &imports) {
        "Driver (SYS)"
    } else if file.characteristics & 2 != 0 {
        "Executable (EXE)"
    } else {
        "Unknown PE type"
    };
    let section_names: Vec<String> =
        file.sections.iter().map(|s| s.name.iter().map(|b| *b as char).collect()).collect();
    let mut event = EventData::new("pe_coff:file")
        .with("imphash", import_hash(&imports))
        .with("pe_type", pe_type)
        .with("section_names", section_names)
        .with("creation_time", time(file.timestamp))
        .with("load_configuration_table_modification_time", file.load_configuration_timestamp().and_then(time));
    if let Some((name, timestamp)) = file.exports() {
        event
            .set("export_dll_name", (!name.is_empty()).then(|| ascii(name)))
            .set("export_table_modification_time", time(timestamp));
    }
    ctx.emit(NAME, event);

    for (imports, is_delayed) in [(imports, false), (file.delayed_imports(), true)] {
        for import in imports.iter().filter(|i| i.timestamp != 0) {
            ctx.emit(
                NAME,
                EventData::new("pe_coff:dll_import")
                    .with("delayed_import", is_delayed)
                    .with("name", ascii(import.library))
                    .with("modification_time", time(import.timestamp)),
            );
        }
    }
    for resource in file.resources(None).into_iter().filter(|r| r.timestamp != 0) {
        ctx.emit(
            NAME,
            EventData::new("pe_coff:resource")
                .with("identifier", resource.identifier)
                .with("name", resource.name)
                .with("modification_time", time(resource.timestamp)),
        );
    }
    Ok(())
}
