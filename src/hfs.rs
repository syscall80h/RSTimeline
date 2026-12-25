//! HFS+ file systems, the names of which are also used for HFSX.

use std::io;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use rustc_hash::FxHashMap;

use crate::bytes::{utf16be, Bytes};
use crate::compression::{decmpfs, decmpfs_header, is_decmpfs_resource};
use crate::datetime::{Dt, Kind as TimeKind};
use crate::image::Volume;
use crate::vfs::{Data, Entry, FileSystem, Kind, Times};

const ROOT_DIRECTORY: u32 = 2;
const EXTENTS_FILE: u32 = 3;
const CATALOG_FILE: u32 = 4;
const ATTRIBUTES_FILE: u32 = 8;
const DATA_FORK: u8 = 0;
const RESOURCE_FORK: u8 = 0xff;
const RESOURCE_FORK_NAME: &str = "rsrc";
const COMPRESSION_ATTRIBUTE: &str = "com.apple.decmpfs";
/// Directory with the files that have multiple hard links.
const LINKED_FILES_DIRECTORY: &str = "\u{2400}\u{2400}\u{2400}\u{2400}HFS+ Private Data";

/// Location of a record: the node and index in the node.
type Location = (u32, u16);

struct Tree {
    data: Data,
    node_size: usize,
    root: u32,
    /// Returns the part of a key by which records are searched.
    identifier: fn(&[u8]) -> io::Result<u64>,
}

impl Tree {
    fn open(data: Data, identifier: fn(&[u8]) -> io::Result<u64>) -> io::Result<Tree> {
        if data.is_empty() {
            return Ok(Tree { data, node_size: 0, root: 0, identifier });
        }
        let (root, node_size) = (data.u32be(16)?, data.u16be(32)? as usize);
        if node_size < 512 {
            return Err(invalid("invalid B-tree header"));
        }
        Ok(Tree { data, node_size, root, identifier })
    }

    fn node(&self, number: u32) -> io::Result<&[u8]> {
        Ok(self.data.at(number as usize * self.node_size, self.node_size)?)
    }

    /// Returns the key and value of a record.
    fn record<'a>(&self, node: &'a [u8], index: usize) -> io::Result<(&'a [u8], &'a [u8])> {
        let offset = |index: usize| node.u16be(self.node_size.saturating_sub(2 + index * 2));
        let (start, end) = (offset(index)? as usize, offset(index + 1)? as usize);
        let record = node.at(start, end.saturating_sub(start))?;
        let key_size = (2 + record.u16be(0)? as usize).next_multiple_of(2);
        Ok((record.at(0, key_size)?, record.tail(key_size)))
    }

    /// Calls a function for all records with an identifier, until it stops.
    fn search(
        &self,
        identifier: u64,
        visit: &mut dyn FnMut(Location, &[u8], &[u8]) -> io::Result<ControlFlow<()>>,
    ) -> io::Result<()> {
        const MAXIMUM_DEPTH: usize = 16;
        let mut number = self.root;
        let mut depth = 0;
        while number != 0 {
            let node = self.node(number)?;
            let count = node.u16be(10)? as usize;
            if node.byte(8)? as i8 == -1 {
                break;
            }
            // The records can start in the child before the first key that is equal.
            let mut child = 0;
            for index in 0..count {
                let (key, value) = self.record(node, index)?;
                if index > 0 && (self.identifier)(key)? >= identifier {
                    break;
                }
                child = value.u32be(0)?;
            }
            depth += 1;
            if child == number || depth > MAXIMUM_DEPTH {
                return Err(invalid("invalid B-tree"));
            }
            number = child;
        }
        let mut remaining = self.data.len() / self.node_size.max(1);
        while number != 0 && remaining > 0 {
            let node = self.node(number)?;
            for index in 0..node.u16be(10)? {
                let (key, value) = self.record(node, index as usize)?;
                let record_identifier = (self.identifier)(key)?;
                if record_identifier > identifier {
                    return Ok(());
                }
                if record_identifier == identifier && visit((number, index), key, value)?.is_break() {
                    return Ok(());
                }
            }
            number = node.u32be(0)?;
            remaining -= 1;
        }
        Ok(())
    }
}

pub struct HfsFileSystem {
    volume: Volume,
    block_size: u64,
    extents: Tree,
    catalog: Tree,
    attributes: Tree,
    /// Catalog records of the files that were listed.
    locations: Mutex<FxHashMap<u32, Location>>,
}

fn invalid(error: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn extents_identifier(identifier: u32, fork: u8) -> u64 {
    (identifier as u64) << 8 | fork as u64
}

fn name(data: &[u8]) -> String {
    utf16be(data).replace('/', ":").replace('\0', "\u{2400}")
}

impl HfsFileSystem {
    pub fn is_supported(data: &[u8]) -> bool {
        matches!(data.at(1024, 2), Ok(b"H+" | b"HX"))
    }

    /// Opens the file system and returns its root directory.
    pub fn open(volume: Volume) -> io::Result<Entry> {
        let header = volume.read(1024, 512)?;
        let block_size = header.u32be(40)? as u64;
        if !block_size.is_power_of_two() || block_size < 512 {
            return Err(invalid("invalid volume header"));
        }
        let catalog_identifier = |key: &[u8]| Ok(key.u32be(2)? as u64);
        let attributes_identifier = |key: &[u8]| Ok(key.u32be(4)? as u64);
        let empty = || Data::Owned(Vec::new());
        let mut file_system = HfsFileSystem {
            volume,
            block_size,
            extents: Tree::open(empty(), |key| Ok(extents_identifier(key.u32be(4)?, key.byte(2)?)))?,
            catalog: Tree::open(empty(), catalog_identifier)?,
            attributes: Tree::open(empty(), attributes_identifier)?,
            locations: Mutex::default(),
        };
        let extents = file_system.read_fork(EXTENTS_FILE, DATA_FORK, header.at(192, 80)?)?;
        file_system.extents = Tree::open(extents, file_system.extents.identifier)?;
        let catalog = file_system.read_fork(CATALOG_FILE, DATA_FORK, header.at(272, 80)?)?;
        file_system.catalog = Tree::open(catalog, catalog_identifier)?;
        let attributes = file_system.read_fork(ATTRIBUTES_FILE, DATA_FORK, header.at(352, 80)?)?;
        file_system.attributes = Tree::open(attributes, attributes_identifier)?;

        let root = root_directory(Arc::new(file_system));
        // The targets of hard links must be known before the links are listed.
        if let Some(directory) = root.list()?.into_iter().find(|entry| entry.name() == LINKED_FILES_DIRECTORY) {
            directory.list()?;
        }
        Ok(root)
    }

    /// Reads a fork, of which the first 8 extents are in its descriptor.
    fn read_fork(&self, identifier: u32, fork: u8, descriptor: &[u8]) -> io::Result<Data> {
        let size = descriptor.u64be(0)?;
        let number_of_blocks = descriptor.u32be(12)? as u64;
        if size > number_of_blocks * self.block_size || size > self.volume.size {
            return Err(invalid("invalid fork size"));
        }
        let mut extents = Vec::new();
        let mut end = 0;
        let mut add = |first: u64, data: &[u8]| {
            let mut block = first;
            for extent in data.chunks_exact(8) {
                let count = extent.u32be(4)? as u64;
                if count > 0 {
                    extents.push((block * self.block_size, count * self.block_size, extent.u32be(0)? as u64 * self.block_size));
                }
                block += count;
            }
            end = end.max(block);
            io::Result::Ok(())
        };
        add(0, descriptor.at(16, 64)?)?;
        let is_complete = descriptor.at(16, 64)?.chunks_exact(8).map(|extent| extent.u32be(4).unwrap_or(0) as u64).sum::<u64>()
            >= number_of_blocks;
        if !is_complete {
            self.extents.search(extents_identifier(identifier, fork), &mut |_, key, value| {
                add(key.u32be(8)? as u64, value.at(0, 64)?)?;
                Ok(ControlFlow::Continue(()))
            })?;
        }
        if end < number_of_blocks {
            return Err(invalid("missing extents"));
        }
        self.volume.read_parts(&extents, size)
    }

    /// Returns the catalog record of a file or directory.
    fn catalog_record(&self, identifier: u32) -> io::Result<&[u8]> {
        let location = self.locations.lock().unwrap().get(&identifier).copied();
        let (node, index) = location.ok_or_else(|| invalid("missing catalog record"))?;
        Ok(self.catalog.record(self.catalog.node(node)?, index as usize)?.1)
    }

    /// Returns the names of the extended attributes and the value of the one with compressed data.
    fn read_attributes(&self, identifier: u32) -> io::Result<(Vec<String>, Option<&[u8]>)> {
        const INLINE_DATA: u32 = 0x10;
        const FORK_DATA: u32 = 0x20;
        let mut names = Vec::new();
        let mut location = None;
        self.attributes.search(identifier as u64, &mut |record_location, key, value| {
            let kind = value.u32be(0)?;
            if kind == INLINE_DATA || kind == FORK_DATA {
                let name = name(key.at(14, key.u16be(12)? as usize * 2)?);
                if kind == INLINE_DATA && name == COMPRESSION_ATTRIBUTE {
                    location = Some(record_location);
                }
                names.push(name);
            }
            Ok(ControlFlow::Continue(()))
        })?;
        let compressed = match location {
            Some((node, index)) => {
                let value = self.attributes.record(self.attributes.node(node)?, index as usize)?.1;
                Some(value.at(16, value.u32be(12)? as usize)?).filter(|data| decmpfs_header(data).is_some())
            }
            None => None,
        };
        Ok((names, compressed))
    }

    /// Adds the entry of a catalog record and that of its resource fork.
    fn add_entry(self: &Arc<Self>, path: String, record: &[u8], entries: &mut Vec<Entry>) -> io::Result<()> {
        const HAS_ADDED_TIME: u16 = 0x80;
        const MAXIMUM_RESERVED_IDENTIFIER: u32 = 2;
        let mut identifier = record.u32be(8)?;
        let mut record = record;
        let mut links = 1;
        if record.u16be(0)? == 2 && record.at(48, 8)? == b"hlnkhfs+" && record.u32be(44)? > MAXIMUM_RESERVED_IDENTIFIER {
            identifier = record.u32be(44)?;
            record = self.catalog_record(identifier)?;
            links = record.u32be(44)?;
        }
        let is_file = record.u16be(0)? == 2;
        let mode = record.u16be(42)?;
        let kind = match mode >> 12 {
            1 => Kind::Pipe,
            2 => Kind::CharacterDevice,
            4 => Kind::Directory,
            6 => Kind::BlockDevice,
            8 => Kind::File,
            10 => Kind::Link,
            12 => Kind::Socket,
            _ if is_file => Kind::File,
            _ => Kind::Directory,
        };
        let (names, compressed) = self.read_attributes(identifier)?;
        let compressed = compressed.and_then(decmpfs_header);
        let time = |offset: usize| record.u32be(offset).ok().map(|time| Dt::int(TimeKind::Hfs, time));
        let mut entry = Entry::new(self.clone(), path, kind);
        entry.size = Some(match compressed {
            Some((_, size)) => size,
            None if is_file => record.u64be(88)?,
            None => 0,
        });
        entry.inode = Some(identifier as u64);
        entry.mode = Some((mode & 0xfff) as u32);
        entry.owner = Some(record.u32be(32)?);
        entry.group = Some(record.u32be(36)?);
        entry.links = Some(links);
        entry.times = Times {
            access: time(24),
            added: (record.u16be(2)? & HAS_ADDED_TIME != 0).then_some(Dt::posix(record.i32be(68)?)),
            backup: time(28),
            change: time(20),
            creation: time(12),
            modification: time(16),
            deletion: None,
        };
        entry.attribute_names = names;
        if is_file && record.u64be(168)? > 0 && !compressed.is_some_and(|(method, _)| is_decmpfs_resource(method)) {
            entries.push(Entry { kind: Kind::File, stream: Some(RESOURCE_FORK_NAME.to_owned()), ..entry.clone() });
        }
        entries.push(entry);
        Ok(())
    }
}

fn root_directory(file_system: Arc<HfsFileSystem>) -> Entry {
    let mut entry = Entry::new(file_system, "/".to_owned(), Kind::Directory);
    entry.inode = Some(ROOT_DIRECTORY as u64);
    entry
}

impl FileSystem for HfsFileSystem {
    fn type_indicator(&self) -> &'static str {
        "HFS"
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.volume.path_spec)
    }

    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        let identifier = directory.inode.ok_or(io::ErrorKind::NotFound)?;
        let mut found = Vec::new();
        self.catalog.search(identifier, &mut |location, key, value| {
            // The other types are references to the parent directory.
            if matches!(value.u16be(0)?, 1 | 2) {
                found.push((value.u32be(8)?, location, name(key.at(8, key.u16be(6)? as usize * 2)?)));
            }
            Ok(ControlFlow::Continue(()))
        })?;
        self.locations.lock().unwrap().extend(found.iter().map(|(identifier, location, _)| (*identifier, *location)));
        let mut entries = Vec::new();
        for (_, (node, index), name) in found {
            let path = format!("{}/{}", directory.path.trim_end_matches('/'), name);
            let record = self.catalog.record(self.catalog.node(node)?, index as usize)?.1;
            // The other files are still processed when one is corrupted.
            if let Err(error) = self.add_entry(path, record, &mut entries) {
                eprintln!("unable to read {} in {}: {}", name, directory.path, error);
            }
        }
        Ok(entries)
    }

    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        let mut entry = root_directory(self);
        for name in path.split('/').filter(|name| !name.is_empty()) {
            entry = entry.list().ok()?.into_iter().find(|child| child.stream.is_none() && child.name() == name)?;
        }
        Some(entry)
    }

    fn read(&self, entry: &Entry) -> io::Result<Data> {
        let identifier = entry.inode.ok_or(io::ErrorKind::NotFound)? as u32;
        let record = self.catalog_record(identifier)?;
        let resource_fork = || self.read_fork(identifier, RESOURCE_FORK, record.at(168, 80)?);
        if entry.stream.is_some() {
            return resource_fork();
        }
        match self.read_attributes(identifier)?.1 {
            Some(attribute) => decmpfs(attribute, resource_fork),
            None => self.read_fork(identifier, DATA_FORK, record.at(88, 80)?),
        }
    }

    fn link(&self, entry: &Entry) -> Option<String> {
        let data = self.read(entry).ok().filter(|_| entry.kind == Kind::Link)?;
        Some(String::from_utf8_lossy(&data).into_owned())
    }
}
