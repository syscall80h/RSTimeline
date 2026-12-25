//! Extended (ext2, ext3 and ext4) file systems.

use std::io;
use std::sync::Arc;

use crate::bytes::{until_nul, Bytes};
use crate::compression::build_data;
use crate::datetime::Dt;
use crate::image::Volume;
use crate::vfs::{Data, Entry, FileSystem, Kind, Times};

const ROOT_DIRECTORY: u64 = 2;
const ATTRIBUTES_SIGNATURE: u32 = 0xea02_0000;
const EXTENTS_FLAG: u32 = 0x80000;
const INLINE_DATA_FLAG: u32 = 0x1000_0000;

pub struct ExtFileSystem {
    volume: Volume,
    block_size: u64,
    inode_size: usize,
    inodes_per_group: u64,
    number_of_inodes: u64,
    /// Offsets of the inode tables of the block groups.
    inode_tables: Vec<u64>,
}

/// Blocks of a file: the first block, number of blocks and location.
type Extent = (u64, u64, u64);

fn invalid(error: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl ExtFileSystem {
    pub fn is_supported(data: &[u8]) -> bool {
        data.u16(1024 + 56) == Ok(0xef53)
    }

    /// Opens the file system and returns its root directory.
    pub fn open(volume: Volume) -> io::Result<Entry> {
        const META_BLOCK_GROUPS: u32 = 0x10;
        const LARGE_DESCRIPTORS: u32 = 0x80;
        let super_block = volume.read(1024, 1024)?;
        let features = super_block.u32(96)?;
        if features & META_BLOCK_GROUPS != 0 {
            return Err(invalid("meta block groups are not supported"));
        }
        let block_size = 1024 << super_block.u32(24)?.min(6);
        let blocks_per_group = super_block.u32(32)? as u64;
        let inodes_per_group = super_block.u32(40)? as u64;
        let inode_size = if super_block.u32(76)? == 0 { 128 } else { super_block.u16(88)? as usize };
        if blocks_per_group == 0 || inodes_per_group == 0 || inode_size < 128 {
            return Err(invalid("invalid super block"));
        }
        let has_large_descriptors = features & LARGE_DESCRIPTORS != 0;
        let descriptor_size = if has_large_descriptors { (super_block.u16(254)? as usize).max(64) } else { 32 };
        let number_of_inodes = super_block.u32(0)? as u64;
        let first_block = super_block.u32(20)? as u64;
        let count = number_of_inodes.div_ceil(inodes_per_group) as usize;
        let descriptors = volume.read((first_block + 1) * block_size, count * descriptor_size)?;
        let mut inode_tables = Vec::with_capacity(count);
        for descriptor in descriptors.chunks_exact(descriptor_size) {
            let high = if has_large_descriptors { descriptor.u32(40)? as u64 } else { 0 };
            inode_tables.push((high << 32 | descriptor.u32(8)? as u64) * block_size);
        }
        let file_system =
            Arc::new(ExtFileSystem { volume, block_size, inode_size, inodes_per_group, number_of_inodes, inode_tables });
        file_system.inode(ROOT_DIRECTORY)?;
        let mut entry = Entry::new(file_system, "/".to_owned(), Kind::Directory);
        entry.inode = Some(ROOT_DIRECTORY);
        Ok(entry)
    }

    fn inode(&self, number: u64) -> io::Result<Vec<u8>> {
        if number == 0 || number > self.number_of_inodes {
            return Err(invalid("invalid inode number"));
        }
        let table = self.inode_tables[((number - 1) / self.inodes_per_group) as usize];
        let offset = table + (number - 1) % self.inodes_per_group * self.inode_size as u64;
        self.volume.read(offset, self.inode_size)
    }

    fn entry(self: &Arc<Self>, number: u64, path: String) -> io::Result<Entry> {
        let inode = self.inode(number)?;
        let mode = inode.u16(0)?;
        let kind = match mode >> 12 {
            1 => Kind::Pipe,
            2 => Kind::CharacterDevice,
            4 => Kind::Directory,
            6 => Kind::BlockDevice,
            10 => Kind::Link,
            12 => Kind::Socket,
            _ => Kind::File,
        };
        let has_extra_times = self.inode_size > 128;
        let time = |offset: usize, extra_offset: usize| -> Option<Dt> {
            let seconds = inode.i32(offset).ok()? as i64;
            if !has_extra_times {
                return Some(Dt::posix(seconds));
            }
            let extra = inode.u32(extra_offset).ok()? as i64;
            Some(Dt::posix_ns((seconds + ((extra & 3) << 32)) as i128 * 1_000_000_000 + (extra >> 2) as i128))
        };
        let mut entry = Entry::new(self.clone(), path, kind);
        entry.size = Some(if kind == Kind::Directory { 0 } else { file_size(&inode)? });
        entry.inode = Some(number);
        entry.mode = Some((mode & 0xfff) as u32);
        entry.owner = Some(inode.u16(2)? as u32 | (inode.u16(120)? as u32) << 16);
        entry.group = Some(inode.u16(24)? as u32 | (inode.u16(122)? as u32) << 16);
        entry.links = Some(inode.u16(26)? as u32);
        entry.times = Times {
            access: time(8, 140),
            change: time(12, 132),
            modification: time(16, 136),
            creation: time(144, 148).filter(|_| has_extra_times && (inode.u32(144) != Ok(0) || inode.u32(148) != Ok(0))),
            deletion: Some(inode.u32(20)?).filter(|seconds| *seconds != 0).map(Dt::posix),
        };
        entry.attribute_names = self.attribute_names(&inode).unwrap_or_default();
        Ok(entry)
    }

    /// Returns the names of the extended attributes in an inode and its block with attributes.
    fn attribute_names(&self, inode: &[u8]) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        if inode.len() > 132 {
            let offset = 128 + inode.u16(128)? as usize;
            if inode.u32(offset) == Ok(ATTRIBUTES_SIGNATURE) {
                read_attributes(inode.tail(offset + 4), &mut |name, _| names.push(name));
            }
        }
        let block = inode.u32(104)? as u64 | (inode.u16(118)? as u64) << 32;
        if block != 0 {
            let data = self.volume.read(block * self.block_size, self.block_size as usize)?;
            if data.u32(0) == Ok(ATTRIBUTES_SIGNATURE) {
                read_attributes(data.tail(32), &mut |name, _| names.push(name));
            }
        }
        Ok(names)
    }

    fn read_inode(&self, inode: &[u8]) -> io::Result<Data> {
        let size = file_size(inode)?;
        let flags = inode.u32(32)?;
        let is_link = inode.u16(0)? >> 12 == 10;
        if flags & INLINE_DATA_FLAG != 0 || is_link && size < 60 {
            return Ok(Data::Owned(inline_data(inode, size as usize)?));
        }
        let mut extents = Vec::new();
        if flags & EXTENTS_FLAG != 0 {
            self.read_extents(inode.at(40, 60)?, 0, &mut extents)?;
        } else {
            self.read_block_map(inode.at(40, 60)?, size.div_ceil(self.block_size), &mut extents)?;
        }
        if let [(0, count, location)] = extents.as_slice() {
            if count * self.block_size >= size {
                if let Some(data) = self.volume.slice(location * self.block_size, size as usize) {
                    return Ok(data);
                }
            }
        }
        build_data(size, |data| {
            for (first, count, location) in &extents {
                let start = first.saturating_mul(self.block_size).min(size) as usize;
                let end = (first + count).saturating_mul(self.block_size).min(size) as usize;
                self.volume.read_at(location * self.block_size, &mut data[start..end])?;
            }
            Ok(())
        })
    }

    fn read_extents(&self, node: &[u8], level: usize, extents: &mut Vec<Extent>) -> io::Result<()> {
        const MAXIMUM_LEVEL: usize = 5;
        const MAXIMUM_INITIALIZED_SIZE: u16 = 32768;
        if node.u16(0)? != 0xf30a || level > MAXIMUM_LEVEL {
            return Err(invalid("invalid extents"));
        }
        let depth = node.u16(6)?;
        for index in 0..node.u16(2)? as usize {
            let item = node.at(12 + index * 12, 12)?;
            if depth == 0 {
                let count = item.u16(4)?;
                // Larger sizes indicate blocks that have not been written.
                if count <= MAXIMUM_INITIALIZED_SIZE {
                    extents.push((item.u32(0)? as u64, count as u64, (item.u16(6)? as u64) << 32 | item.u32(8)? as u64));
                }
            } else {
                let block = (item.u16(8)? as u64) << 32 | item.u32(4)? as u64;
                let node = self.volume.read(block * self.block_size, self.block_size as usize)?;
                self.read_extents(&node, level + 1, extents)?;
            }
        }
        Ok(())
    }

    fn read_block_map(&self, map: &[u8], count: u64, extents: &mut Vec<Extent>) -> io::Result<()> {
        let mut first = 0;
        for index in 0..15 {
            let level = (index as u32).saturating_sub(11);
            self.read_blocks(map.u32(index * 4)? as u64, level, &mut first, count, extents)?;
        }
        Ok(())
    }

    /// Adds a block or the blocks of an indirect block.
    fn read_blocks(&self, block: u64, level: u32, first: &mut u64, count: u64, extents: &mut Vec<Extent>) -> io::Result<()> {
        if *first >= count {
            return Ok(());
        }
        let blocks_per_block = self.block_size / 4;
        if block == 0 {
            *first += blocks_per_block.pow(level);
        } else if level == 0 {
            match extents.last_mut().filter(|last| last.0 + last.1 == *first && last.2 + last.1 == block) {
                Some(last) => last.1 += 1,
                None => extents.push((*first, 1, block)),
            }
            *first += 1;
        } else {
            for item in self.volume.read(block * self.block_size, self.block_size as usize)?.chunks_exact(4) {
                self.read_blocks(item.u32(0)? as u64, level - 1, first, count, extents)?;
            }
        }
        Ok(())
    }
}

fn file_size(inode: &[u8]) -> io::Result<u64> {
    Ok((inode.u32(108)? as u64) << 32 | inode.u32(4)? as u64)
}

/// Returns data that is stored in an inode, which continues in an extended attribute.
fn inline_data(inode: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut data = inode.at(40, size.min(60))?.to_vec();
    if data.len() < size {
        let values = inode.tail(128 + inode.u16(128)? as usize + 4);
        read_attributes(values, &mut |name, entry| {
            if name == "system.data" {
                let (offset, value_size) = (entry.u16(2).unwrap_or(0) as usize, entry.u32(8).unwrap_or(0) as usize);
                data.extend_from_slice(values.at(offset, value_size).unwrap_or(&[]));
            }
        });
        data.resize(size, 0);
    }
    Ok(data)
}

/// Calls a function with the name and entry of every extended attribute.
fn read_attributes(data: &[u8], add: &mut dyn FnMut(String, &[u8])) {
    let mut offset = 0;
    while let Ok(entry) = data.at(offset, 16) {
        if entry.u32(0) == Ok(0) {
            break;
        }
        let size = entry[0] as usize;
        let prefix = match entry[1] {
            1 => "user.",
            2 => "system.posix_acl_access",
            3 => "system.posix_acl_default",
            4 => "trusted.",
            6 => "security.",
            7 => "system.",
            8 => "system.richacl",
            _ => "",
        };
        let name = data.at(offset + 16, size).unwrap_or(&[]);
        add(format!("{}{}", prefix, String::from_utf8_lossy(name)), entry);
        offset += (16 + size).next_multiple_of(4);
    }
}

impl FileSystem for ExtFileSystem {
    fn type_indicator(&self) -> &'static str {
        "EXT"
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.volume.path_spec)
    }

    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        let inode = self.inode(directory.inode.ok_or(io::ErrorKind::NotFound)?)?;
        let is_inline = inode.u32(32)? & INLINE_DATA_FLAG != 0;
        let data = self.read_inode(&inode)?;
        // Inline data starts with the inode number of the parent directory.
        let mut offset = if is_inline { 4 } else { 0 };
        let mut entries = Vec::new();
        while let Ok(item) = data.at(offset, 8) {
            let (number, size) = (item.u32(0)? as u64, item.u16(4)? as usize);
            if size < 8 {
                break;
            }
            let name = data.at(offset + 8, item[6] as usize).unwrap_or(&[]);
            offset += size;
            if number == 0 || name.is_empty() || matches!(name, b"." | b"..") {
                continue;
            }
            let path = format!("{}/{}", directory.path.trim_end_matches('/'), String::from_utf8_lossy(until_nul(name)));
            // The other files are still processed when one is corrupted.
            match self.entry(number, path) {
                Ok(entry) => entries.push(entry),
                Err(error) => eprintln!("unable to read entry in {}: {}", directory.path, error),
            }
        }
        Ok(entries)
    }

    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        let mut entry = Entry::new(self.clone(), "/".to_owned(), Kind::Directory);
        entry.inode = Some(ROOT_DIRECTORY);
        for name in path.split('/').filter(|name| !name.is_empty()) {
            entry = entry.list().ok()?.into_iter().find(|child| child.name() == name)?;
        }
        Some(entry)
    }

    fn read(&self, entry: &Entry) -> io::Result<Data> {
        self.read_inode(&self.inode(entry.inode.ok_or(io::ErrorKind::NotFound)?)?)
    }

    fn link(&self, entry: &Entry) -> Option<String> {
        let data = self.read(entry).ok().filter(|_| entry.kind == Kind::Link)?;
        Some(String::from_utf8_lossy(&data).into_owned())
    }
}
