//! APFS containers and file systems.

use std::io;
use std::ops::RangeInclusive;
use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::bytes::{until_nul, Bytes};
use crate::compression::{decmpfs, decmpfs_header};
use crate::datetime::{Dt, Kind as TimeKind};
use crate::image::Volume;
use crate::vfs::{Data, Entry, FileSystem, Kind, Times};

const ROOT_DIRECTORY: u64 = 2;
const COMPRESSION_ATTRIBUTE: &str = "com.apple.decmpfs";
const RESOURCE_FORK_ATTRIBUTE: &str = "com.apple.ResourceFork";
const LINK_ATTRIBUTE: &str = "com.apple.fs.symlink";

/// Types of the records of the file system tree.
const INODE: u8 = 3;
const EXTENDED_ATTRIBUTE: u8 = 4;
const FILE_EXTENT: u8 = 8;
const DIRECTORY_ENTRY: u8 = 9;

fn invalid(error: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// A volume within a container.
pub struct ApfsVolume {
    container: Volume,
    block_size: usize,
    /// Block with the super block of the volume.
    super_block: u64,
    /// Name such as "apfs1".
    pub name: String,
    path_spec: String,
}

type Visitor<'a> = dyn FnMut(&[u8], &[u8]) -> io::Result<()> + 'a;

/// Reads a block, without copying it when possible.
fn read_block(volume: &Volume, block_size: usize, number: u64) -> io::Result<Data> {
    let offset = number.saturating_mul(block_size as u64);
    match volume.slice(offset, block_size) {
        Some(data) => Ok(data),
        None => Ok(Data::Owned(volume.read(offset, block_size)?)),
    }
}

/// Calls a function for the records in a B-tree that have an order within a range.
fn search_tree(
    read_node: &dyn Fn(u64) -> io::Result<Data>,
    number: u64,
    order: &dyn Fn(&[u8]) -> io::Result<u64>,
    range: &RangeInclusive<u64>,
    depth: usize,
    visit: &mut Visitor,
) -> io::Result<()> {
    const MAXIMUM_DEPTH: usize = 16;
    const ROOT: u16 = 1;
    const LEAF: u16 = 2;
    const FIXED_SIZES: u16 = 4;
    const HEADER_SIZE: usize = 56;
    const FOOTER_SIZE: usize = 40;
    let node = read_node(number)?;
    let flags = node.u16(32)?;
    let count = node.u32(36)? as usize;
    let table = HEADER_SIZE + node.u16(40)? as usize;
    let keys = table + node.u16(42)? as usize;
    let end = node.len() - if flags & ROOT != 0 { FOOTER_SIZE } else { 0 };
    if depth > MAXIMUM_DEPTH || count > node.len() / 4 {
        return Err(invalid("invalid B-tree node"));
    }
    let record = |index: usize| -> io::Result<(&[u8], &[u8])> {
        if flags & FIXED_SIZES != 0 {
            let item = node.at(table + index * 4, 4)?;
            let value = end.saturating_sub(item.u16(2)? as usize);
            return Ok((node.tail(keys + item.u16(0)? as usize), &node[value..end]));
        }
        let item = node.at(table + index * 8, 8)?;
        let key = node.at(keys + item.u16(0)? as usize, item.u16(2)? as usize)?;
        Ok((key, node.at(end.saturating_sub(item.u16(4)? as usize), item.u16(6)? as usize)?))
    };
    // Find the first record within the range.
    let (mut first, mut last) = (0, count);
    while first < last {
        let middle = (first + last) / 2;
        match order(record(middle)?.0)? < *range.start() {
            true => first = middle + 1,
            false => last = middle,
        }
    }
    if flags & LEAF == 0 {
        // The range can start in the child before it.
        first = first.saturating_sub(1);
    }
    for index in first..count {
        let (key, value) = record(index)?;
        if order(key)? > *range.end() {
            break;
        }
        if flags & LEAF != 0 {
            visit(key, value)?;
        } else {
            search_tree(read_node, value.u64(0)?, order, range, depth + 1, visit)?;
        }
    }
    Ok(())
}

/// Reads an object map: the blocks of the last version of every object.
fn read_object_map(volume: &Volume, block_size: usize, block: u64) -> io::Result<FxHashMap<u64, u64>> {
    const DELETED: u32 = 1;
    let read_node = |number| read_block(volume, block_size, number);
    let tree = read_node(block)?.u64(48)?;
    let mut objects = FxHashMap::default();
    search_tree(&read_node, tree, &|key| Ok(key.u64(0)?), &(0..=u64::MAX), 0, &mut |key, value| {
        // Versions are sorted by transaction.
        match value.u32(0)? & DELETED {
            0 => objects.insert(key.u64(0)?, value.u64(8)?),
            _ => objects.remove(&key.u64(0)?),
        };
        Ok(())
    })?;
    Ok(objects)
}

pub fn is_container(data: &[u8]) -> bool {
    data.at(32, 4) == Ok(b"NXSB")
}

/// Returns the volumes of a container.
pub fn volumes(container: &Volume) -> io::Result<Vec<ApfsVolume>> {
    const FUSION: u64 = 0x100;
    const MAXIMUM_NUMBER_OF_VOLUMES: usize = 100;
    let mut super_block = Data::Owned(container.read(0, 4096)?);
    let block_size = super_block.u32(36)? as usize;
    if !(4096..=65536).contains(&block_size) {
        return Err(invalid("invalid container super block"));
    }
    // The first block can be outdated, find the last checkpoint.
    let (first, count) = (super_block.u64(112)?, super_block.u32(104)? & 0x7fff_ffff);
    for number in first..first.saturating_add(count as u64) {
        let Ok(block) = read_block(container, block_size, number) else { break };
        if is_container(&block) && block.u64(16)? > super_block.u64(16)? {
            super_block = block;
        }
    }
    if super_block.u64(64)? & FUSION != 0 {
        return Err(invalid("fusion drives are not supported"));
    }
    let objects = read_object_map(container, block_size, super_block.u64(160)?)?;
    let mut volumes = Vec::new();
    for index in 0..MAXIMUM_NUMBER_OF_VOLUMES {
        let identifier = super_block.u64(184 + index * 8)?;
        if identifier == 0 {
            continue;
        }
        let number = volumes.len() + 1;
        let path_spec = format!(
            "{{\"__type__\": \"PathSpec\", \"location\": \"/apfs{}\", \"parent\": {}, \"type_indicator\": \"APFS_CONTAINER\", \"volume_index\": {}}}",
            number, container.path_spec, number - 1
        );
        let super_block = *objects.get(&identifier).ok_or_else(|| invalid("missing volume super block"))?;
        volumes.push(ApfsVolume { container: container.clone(), block_size, super_block, name: format!("apfs{}", number), path_spec });
    }
    Ok(volumes)
}

pub struct ApfsFileSystem {
    volume: ApfsVolume,
    objects: FxHashMap<u64, u64>,
    root_tree: u64,
    /// The numbers of the nodes of the file system tree are blocks instead of object identifiers.
    has_physical_tree: bool,
    has_hashed_names: bool,
    /// Tree with the extents of a sealed volume, which are not in the file system tree.
    extents_tree: Option<u64>,
}

struct Inode {
    data: Vec<u8>,
    size: u64,
}

/// Value of an extended attribute.
enum Attribute {
    Embedded(Vec<u8>),
    /// Identifier and size of a data stream.
    Stream(u64, u64),
}

impl ApfsFileSystem {
    /// Opens the file system and returns its root directory, or none if it is encrypted.
    pub fn open(volume: ApfsVolume) -> io::Result<Option<Entry>> {
        const UNENCRYPTED: u64 = 1;
        const CASE_INSENSITIVE: u64 = 0x1;
        const NORMALIZATION_INSENSITIVE: u64 = 0x8;
        const SEALED: u64 = 0x20;
        const STORAGE_MASK: u32 = 0xc000_0000;
        const PHYSICAL: u32 = 0x4000_0000;
        let super_block = read_block(&volume.container, volume.block_size, volume.super_block)?;
        if super_block.at(32, 4)? != b"APSB" {
            return Err(invalid("invalid volume super block"));
        }
        if super_block.u64(264)? & UNENCRYPTED == 0 {
            return Ok(None);
        }
        let features = super_block.u64(56)?;
        let file_system = Arc::new(ApfsFileSystem {
            objects: read_object_map(&volume.container, volume.block_size, super_block.u64(128)?)?,
            root_tree: super_block.u64(136)?,
            has_physical_tree: super_block.u32(116)? & STORAGE_MASK == PHYSICAL,
            has_hashed_names: features & (CASE_INSENSITIVE | NORMALIZATION_INSENSITIVE) != 0,
            extents_tree: if features & SEALED != 0 { Some(super_block.u64(1032)?) } else { None },
            volume,
        });
        file_system.inode(ROOT_DIRECTORY)?;
        Ok(Some(root_directory(file_system)))
    }

    /// Calls a function for the records of an object.
    fn search(&self, identifier: u64, kind: u8, visit: &mut Visitor) -> io::Result<()> {
        let order = |key: &[u8]| {
            // The type is stored in the highest 4 bits, but records are sorted by object first.
            Ok(key.u64(0)?.rotate_left(4))
        };
        let read_node = |number| {
            let block = if self.has_physical_tree { Some(&number) } else { self.objects.get(&number) };
            let block = block.ok_or_else(|| invalid("missing B-tree node"))?;
            read_block(&self.volume.container, self.volume.block_size, *block)
        };
        let key = identifier << 4 | kind as u64;
        search_tree(&read_node, self.root_tree, &order, &(key..=key), 0, visit)
    }

    fn inode(&self, identifier: u64) -> io::Result<Inode> {
        const FIELDS_OFFSET: usize = 92;
        const DATA_STREAM: u8 = 8;
        let mut data = Vec::new();
        self.search(identifier, INODE, &mut |_, value| {
            data = value.to_vec();
            Ok(())
        })?;
        data.at(0, FIELDS_OFFSET).map_err(|_| invalid("missing inode"))?;
        // The extended fields are optional, the size is in one of these.
        let mut size = 0;
        let count = data.u16(FIELDS_OFFSET).unwrap_or(0) as usize;
        let mut offset = FIELDS_OFFSET + 4 + count * 4;
        for field in data.tail(FIELDS_OFFSET + 4).chunks_exact(4).take(count) {
            if field[0] == DATA_STREAM {
                size = data.u64(offset)?;
            }
            offset += (field.u16(2)? as usize).next_multiple_of(8);
        }
        Ok(Inode { data, size })
    }

    fn attributes(&self, identifier: u64) -> io::Result<Vec<(String, Attribute)>> {
        const STREAM: u16 = 1;
        let mut attributes = Vec::new();
        self.search(identifier, EXTENDED_ATTRIBUTE, &mut |key, value| {
            let name = String::from_utf8_lossy(until_nul(key.at(10, key.u16(8)? as usize)?)).into_owned();
            let data = value.at(4, value.u16(2)? as usize)?;
            let attribute = match value.u16(0)? & STREAM {
                0 => Attribute::Embedded(data.to_vec()),
                _ => Attribute::Stream(data.u64(0)?, data.u64(8)?),
            };
            attributes.push((name, attribute));
            Ok(())
        })?;
        Ok(attributes)
    }

    fn read_attribute(&self, attribute: &Attribute) -> io::Result<Data> {
        match attribute {
            Attribute::Embedded(data) => Ok(Data::Owned(data.clone())),
            Attribute::Stream(identifier, size) => self.read_stream(*identifier, *size),
        }
    }

    fn read_stream(&self, identifier: u64, size: u64) -> io::Result<Data> {
        const SIZE_MASK: u64 = (1 << 56) - 1;
        let block_size = self.volume.block_size as u64;
        let mut extents = Vec::new();
        let mut add = |key: &[u8], value: &[u8]| {
            let block = value.u64(8)?;
            // Block 0 indicates a sparse range.
            if block != 0 {
                extents.push((key.u64(8)?, value.u64(0)? & SIZE_MASK, block.saturating_mul(block_size)));
            }
            Ok(())
        };
        match self.extents_tree {
            Some(tree) => {
                let read_node = |number| read_block(&self.volume.container, self.volume.block_size, number);
                search_tree(&read_node, tree, &|key| Ok(key.u64(0)?), &(identifier..=identifier), 0, &mut add)?;
            }
            None => self.search(identifier, FILE_EXTENT, &mut add)?,
        }
        self.volume.container.read_parts(&extents, size)
    }

    fn entry(self: &Arc<Self>, identifier: u64, path: String, added_time: i64) -> io::Result<Entry> {
        let inode = self.inode(identifier)?;
        let data = &inode.data;
        let mode = data.u16(80)?;
        let kind = match mode >> 12 {
            1 => Kind::Pipe,
            2 => Kind::CharacterDevice,
            4 => Kind::Directory,
            6 => Kind::BlockDevice,
            10 => Kind::Link,
            12 => Kind::Socket,
            _ => Kind::File,
        };
        let attributes = self.attributes(identifier)?;
        let compressed = attributes.iter().find(|(name, _)| name == COMPRESSION_ATTRIBUTE);
        let compressed = match compressed {
            Some((_, attribute)) => decmpfs_header(&self.read_attribute(attribute)?),
            None => None,
        };
        let time = |time: i64| Some(Dt::int(TimeKind::Apfs, time));
        let mut entry = Entry::new(self.clone(), path, kind);
        entry.size = Some(compressed.map_or(inode.size, |(_, size)| size));
        entry.inode = Some(identifier);
        entry.mode = Some((mode & 0xfff) as u32);
        entry.owner = Some(data.u32(72)?);
        entry.group = Some(data.u32(76)?);
        entry.links = Some(data.u32(56)?);
        entry.times = Times {
            access: time(data.i64(40)?),
            added: time(added_time),
            change: time(data.i64(32)?),
            creation: time(data.i64(16)?),
            modification: time(data.i64(24)?),
            ..Times::default()
        };
        entry.attribute_names = attributes.into_iter().map(|(name, _)| name).collect();
        Ok(entry)
    }
}

fn root_directory(file_system: Arc<ApfsFileSystem>) -> Entry {
    let mut entry = Entry::new(file_system, "/".to_owned(), Kind::Directory);
    entry.inode = Some(ROOT_DIRECTORY);
    entry
}

impl FileSystem for ApfsFileSystem {
    fn type_indicator(&self) -> &'static str {
        "APFS"
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.volume.path_spec)
    }

    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        const NAME_SIZE_MASK: u32 = 0x3ff;
        let mut found = Vec::new();
        self.search(directory.inode.ok_or(io::ErrorKind::NotFound)?, DIRECTORY_ENTRY, &mut |key, value| {
            let name = match self.has_hashed_names {
                true => key.at(12, (key.u32(8)? & NAME_SIZE_MASK) as usize)?,
                false => key.at(10, key.u16(8)? as usize)?,
            };
            found.push((String::from_utf8_lossy(until_nul(name)).into_owned(), value.u64(0)?, value.i64(8)?));
            Ok(())
        })?;
        let mut entries = Vec::new();
        for (name, identifier, added_time) in found {
            let path = format!("{}/{}", directory.path.trim_end_matches('/'), name);
            // The other files are still processed when one is corrupted.
            match self.entry(identifier, path, added_time) {
                Ok(entry) => entries.push(entry),
                Err(error) => eprintln!("unable to read {} in {}: {}", name, directory.path, error),
            }
        }
        Ok(entries)
    }

    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        let mut entry = root_directory(self);
        for name in path.split('/').filter(|name| !name.is_empty()) {
            entry = entry.list().ok()?.into_iter().find(|child| child.name() == name)?;
        }
        Some(entry)
    }

    fn read(&self, entry: &Entry) -> io::Result<Data> {
        let identifier = entry.inode.ok_or(io::ErrorKind::NotFound)?;
        let inode = self.inode(identifier)?;
        if entry.attribute_names.iter().any(|name| name == COMPRESSION_ATTRIBUTE) {
            let attributes = self.attributes(identifier)?;
            let read = |name: &str| match attributes.iter().find(|(attribute_name, _)| attribute_name == name) {
                Some((_, attribute)) => self.read_attribute(attribute),
                None => Err(invalid("missing extended attribute")),
            };
            let attribute = read(COMPRESSION_ATTRIBUTE)?;
            if decmpfs_header(&attribute).is_some() {
                return decmpfs(&attribute, || read(RESOURCE_FORK_ATTRIBUTE));
            }
        }
        self.read_stream(inode.data.u64(8)?, inode.size)
    }

    fn link(&self, entry: &Entry) -> Option<String> {
        let attributes = self.attributes(entry.inode?).ok()?;
        let (_, attribute) = attributes.iter().find(|(name, _)| name == LINK_ATTRIBUTE)?;
        Some(String::from_utf8_lossy(until_nul(&self.read_attribute(attribute).ok()?)).into_owned())
    }
}
