//! Portable Executable (PE) files.

use crate::bytes::{until_nul, utf16, Bytes};

type Result<T> = std::result::Result<T, String>;

const DIRECTORY_EXPORT: usize = 0;
const DIRECTORY_IMPORT: usize = 1;
const DIRECTORY_RESOURCE: usize = 2;
const DIRECTORY_LOAD_CONFIGURATION: usize = 10;
const DIRECTORY_DELAY_IMPORT: usize = 13;

/// Limits the entries that are read from a corrupted file.
const MAXIMUM_ENTRIES: usize = 65536;

pub struct Section<'a> {
    pub name: &'a [u8],
    address: usize,
    virtual_size: usize,
    offset: usize,
    size: usize,
}

pub struct PeFile<'a> {
    data: &'a [u8],
    pub timestamp: u32,
    pub characteristics: u16,
    pub subsystem: u16,
    pub sections: Vec<Section<'a>>,
    is_64_bit: bool,
    image_base: u64,
    directories: Vec<usize>,
}

pub enum Symbol<'a> {
    Name(&'a [u8]),
    Ordinal(u16),
}

pub struct Import<'a> {
    pub library: &'a [u8],
    pub timestamp: u32,
    pub symbols: Vec<Symbol<'a>>,
}

pub struct Resource {
    pub identifier: Option<u32>,
    pub name: Option<String>,
    /// Modification time of a directory.
    pub timestamp: u32,
    offset: usize,
    is_directory: bool,
}

impl<'a> PeFile<'a> {
    pub fn open(data: &'a [u8]) -> Result<PeFile<'a>> {
        let header = data.u32(60)? as usize;
        if data.at(header, 4)? != b"PE\0\0" {
            return Err("unsupported signature".into());
        }
        let optional_header = header + 24;
        let is_64_bit = data.u16(optional_header)? == 0x20b;
        let directories = optional_header + if is_64_bit { 112 } else { 96 };
        let number_of_directories = data.u32(directories - 4)?.min(16) as usize;
        let sections = optional_header + data.u16(header + 20)? as usize;
        let section = |index: usize| -> Result<Section<'a>> {
            let d = data.at(sections + index * 40, 40)?;
            Ok(Section {
                name: &d[..8],
                virtual_size: d.u32(8)? as usize,
                address: d.u32(12)? as usize,
                size: d.u32(16)? as usize,
                offset: d.u32(20)? as usize & !0x1ff,
            })
        };
        Ok(PeFile {
            data,
            timestamp: data.u32(header + 8)?,
            characteristics: data.u16(header + 22)?,
            subsystem: data.u16(optional_header + 68)?,
            sections: (0..data.u16(header + 6)? as usize).map_while(|index| section(index).ok()).collect(),
            is_64_bit,
            image_base: if is_64_bit { data.u64(optional_header + 24)? } else { data.u32(optional_header + 28)? as u64 },
            directories: (0..number_of_directories)
                .map_while(|index| data.u32(directories + index * 8).ok().map(|a| a as usize))
                .collect(),
        })
    }

    /// Returns the data that is loaded at a relative virtual address.
    fn at_address(&self, address: usize) -> &'a [u8] {
        let section = self
            .sections
            .iter()
            .find(|s| (s.address..s.address + s.virtual_size.max(s.size)).contains(&address));
        self.data.tail(section.map_or(address, |s| address - s.address + s.offset))
    }

    fn directory(&self, index: usize) -> Option<&'a [u8]> {
        let address = self.directories.get(index).copied().filter(|a| *a != 0)?;
        Some(self.at_address(address)).filter(|d| !d.is_empty())
    }

    /// Returns the name of the library and modification time of the export table.
    pub fn exports(&self) -> Option<(&'a [u8], u32)> {
        let table = self.directory(DIRECTORY_EXPORT)?;
        Some((until_nul(self.at_address(table.u32(12).ok()? as usize)), table.u32(4).ok()?))
    }

    pub fn load_configuration_timestamp(&self) -> Option<u32> {
        self.directory(DIRECTORY_LOAD_CONFIGURATION)?.u32(4).ok()
    }

    pub fn imports(&self) -> Vec<Import<'a>> {
        self.read_imports(DIRECTORY_IMPORT, 20, |d| {
            let value = |index: usize| d.u32(index * 4).unwrap() as usize;
            (value(3), value(1) as u32, [value(0), value(4)], 0)
        })
    }

    pub fn delayed_imports(&self) -> Vec<Import<'a>> {
        self.read_imports(DIRECTORY_DELAY_IMPORT, 32, |d| {
            // Older files have virtual instead of relative addresses.
            let base = if d.u32(0).unwrap() == 0 && !self.is_64_bit { self.image_base as usize } else { 0 };
            let value = |index: usize| (d.u32(index * 4).unwrap() as usize).saturating_sub(base);
            (value(1), d.u32(28).unwrap(), [value(4), value(3)], base)
        })
    }

    fn read_imports(
        &self,
        directory: usize,
        descriptor_size: usize,
        read: impl Fn(&[u8]) -> (usize, u32, [usize; 2], usize),
    ) -> Vec<Import<'a>> {
        let mut imports = Vec::new();
        for descriptor in self.directory(directory).unwrap_or_default().chunks_exact(descriptor_size) {
            if descriptor.iter().all(|b| *b == 0) || imports.len() == MAXIMUM_ENTRIES {
                break;
            }
            let (library, timestamp, tables, base) = read(descriptor);
            let symbols = tables.into_iter().map(|t| self.read_symbols(t, base)).find(|s| !s.is_empty());
            let Some(symbols) = symbols else { continue };
            let library = until_nul(self.at_address(library));
            let is_valid = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(b);
            let library = if library.iter().all(is_valid) { library } else { b"*invalid*" };
            if !library.is_empty() {
                imports.push(Import { library, timestamp, symbols });
            }
        }
        imports
    }

    fn read_symbols(&self, address: usize, base: usize) -> Vec<Symbol<'a>> {
        let mut symbols = Vec::new();
        if address == 0 {
            return symbols;
        }
        let table = self.at_address(address);
        let size = if self.is_64_bit { 8 } else { 4 };
        for entry in table.chunks_exact(size).take(MAXIMUM_ENTRIES) {
            let (value, flag) = match self.is_64_bit {
                true => (entry.u64(0).unwrap(), 1 << 63),
                false => (entry.u32(0).unwrap() as u64, 1 << 31),
            };
            if value == 0 {
                break;
            }
            if value & flag != 0 {
                symbols.push(Symbol::Ordinal(value as u16));
                continue;
            }
            let name = until_nul(self.at_address((value as usize).saturating_sub(base).saturating_add(2)));
            if !name.is_empty() && name.iter().all(|b| b.is_ascii_alphanumeric() || b"._?@$()<>".contains(b)) {
                symbols.push(Symbol::Name(name));
            }
        }
        symbols
    }

    /// Returns the data of a resource that is not a directory.
    pub fn resource_data(&self, resource: &Resource) -> Option<&'a [u8]> {
        let entry = self.directory(DIRECTORY_RESOURCE)?.tail(resource.offset);
        self.at_address(entry.u32(0).ok()? as usize).at(0, entry.u32(4).ok()? as usize).ok()
    }

    /// Returns the resources of a directory, or those of the root directory.
    pub fn resources(&self, parent: Option<&Resource>) -> Vec<Resource> {
        let Some(data) = self.directory(DIRECTORY_RESOURCE) else { return Vec::new() };
        let directory = match parent {
            Some(parent) if parent.is_directory => data.tail(parent.offset),
            Some(_) => return Vec::new(),
            None => data,
        };
        let number_of_entries =
            directory.u16(12).unwrap_or(0) as usize + directory.u16(14).unwrap_or(0) as usize;
        let read = |index: usize| -> Result<Resource> {
            let entry = directory.at(16 + index * 8, 8)?;
            let (identifier, offset) = (entry.u32(0)?, entry.u32(4)?);
            let is_named = identifier >> 31 != 0;
            let name = data.tail(identifier as usize & 0x7fff_ffff);
            let is_directory = offset >> 31 != 0;
            let offset = offset as usize & 0x7fff_ffff;
            Ok(Resource {
                identifier: (!is_named).then_some(identifier),
                name: if is_named { Some(utf16(name.at(2, name.u16(0)? as usize * 2)?)) } else { None },
                timestamp: if is_directory { data.u32(offset + 4)? } else { 0 },
                offset,
                is_directory,
            })
        };
        (0..number_of_entries).map_while(|index| read(index).ok()).collect()
    }
}
