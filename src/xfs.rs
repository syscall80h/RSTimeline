//! XFS file systems, versions 4 and 5.

use std::io;
use std::sync::Arc;

use crate::bytes::Bytes;
use crate::datetime::Dt;
use crate::image::Volume;
use crate::vfs::{Data, Entry, FileSystem, Kind, Times};

const LOCAL_FORMAT: u8 = 1;
const EXTENTS_FORMAT: u8 = 2;
const TREE_FORMAT: u8 = 3;

pub struct XfsFileSystem {
    volume: Volume,
    block_size: u64,
    directory_block_size: usize,
    inode_size: usize,
    root: u64,
    blocks_per_group: u64,
    /// Number of bits of a block number within a group.
    group_block_bits: u32,
    /// Number of bits of the index of an inode within a block.
    block_inode_bits: u32,
    has_file_types: bool,
    has_checksums: bool,
}

/// Blocks of a file: the first block, number of blocks and location.
type Extent = (u64, u64, u64);

struct Inode {
    data: Vec<u8>,
    /// Number of extents in the data fork.
    extents: u64,
    /// Number of extents in the attributes fork.
    attribute_extents: u64,
    has_large_times: bool,
}

fn invalid(error: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl Inode {
    fn new(data: Vec<u8>) -> io::Result<Inode> {
        const LARGE_TIMES: u64 = 0x8;
        const LARGE_EXTENT_COUNTS: u64 = 0x10;
        if data.at(0, 2)? != b"IN" {
            return Err(invalid("invalid inode"));
        }
        let flags = if data[4] >= 3 { data.u64be(120)? } else { 0 };
        let (extents, attribute_extents) = match flags & LARGE_EXTENT_COUNTS != 0 {
            true => (data.u64be(24)?, data.u32be(76)? as u64),
            false => (data.u32be(76)? as u64, data.u16be(80)? as u64),
        };
        Ok(Inode { data, extents, attribute_extents, has_large_times: flags & LARGE_TIMES != 0 })
    }

    fn has_version_3(&self) -> bool {
        self.data[4] >= 3
    }

    /// Returns the data and attributes fork.
    fn forks(&self) -> (&[u8], &[u8]) {
        let forks = self.data.tail(if self.has_version_3() { 176 } else { 100 });
        match self.data[82] as usize * 8 {
            0 => (forks, &[]),
            offset => forks.split_at(offset.min(forks.len())),
        }
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.data.u64be(56)?)
    }

    fn time(&self, offset: usize) -> Option<Dt> {
        let nanoseconds = if self.has_large_times {
            self.data.u64be(offset).ok()? as i128 - (1 << 31) * 1_000_000_000
        } else {
            self.data.i32be(offset).ok()? as i128 * 1_000_000_000 + self.data.u32be(offset + 4).ok()? as i128
        };
        Some(Dt::posix_ns(nanoseconds))
    }
}

impl XfsFileSystem {
    pub fn is_supported(data: &[u8]) -> bool {
        data.starts_with(b"XFSB")
    }

    /// Opens the file system and returns its root directory.
    pub fn open(volume: Volume) -> io::Result<Entry> {
        const FILE_TYPES: u32 = 0x200;
        const FILE_TYPES_WITH_CHECKSUMS: u32 = 0x1;
        let super_block = volume.read(0, 512)?;
        let has_checksums = super_block.u16be(100)? & 0xf == 5;
        let (block_size, inode_size) = (super_block.u32be(4)? as u64, super_block.u16be(104)? as usize);
        let (block_inode_bits, group_block_bits) = (super_block[123] as u32, super_block[124] as u32);
        let directory_bits = super_block[192] as u32;
        if !(512..=65536).contains(&block_size) || inode_size < 256 || group_block_bits > 31 || block_inode_bits > 8 || directory_bits > 7 {
            return Err(invalid("invalid super block"));
        }
        let file_system = Arc::new(XfsFileSystem {
            volume,
            block_size,
            directory_block_size: (block_size as usize) << directory_bits,
            inode_size,
            root: super_block.u64be(56)?,
            blocks_per_group: super_block.u32be(84)? as u64,
            group_block_bits,
            block_inode_bits,
            has_file_types: match has_checksums {
                true => super_block.u32be(216)? & FILE_TYPES_WITH_CHECKSUMS != 0,
                false => super_block.u32be(200)? & FILE_TYPES != 0,
            },
            has_checksums,
        });
        file_system.inode(file_system.root)?;
        Ok(root_directory(file_system))
    }

    /// Returns the location of a block, the number of which contains that of its allocation group.
    fn block_offset(&self, number: u64) -> u64 {
        let (group, block) = (number >> self.group_block_bits, number & ((1 << self.group_block_bits) - 1));
        group.saturating_mul(self.blocks_per_group).saturating_add(block).saturating_mul(self.block_size)
    }

    fn inode(&self, number: u64) -> io::Result<Inode> {
        let index = number & ((1 << self.block_inode_bits) - 1);
        let offset = self.block_offset(number >> self.block_inode_bits).saturating_add(index * self.inode_size as u64);
        Inode::new(self.volume.read(offset, self.inode_size)?)
    }

    fn entry(self: &Arc<Self>, number: u64, path: String) -> io::Result<Entry> {
        let inode = self.inode(number)?;
        let data = &inode.data;
        let mode = data.u16be(2)?;
        let kind = match mode >> 12 {
            1 => Kind::Pipe,
            2 => Kind::CharacterDevice,
            4 => Kind::Directory,
            6 => Kind::BlockDevice,
            10 => Kind::Link,
            12 => Kind::Socket,
            _ => Kind::File,
        };
        let mut entry = Entry::new(self.clone(), path, kind);
        entry.size = Some(if kind == Kind::Directory { 0 } else { inode.size()? });
        entry.inode = Some(number);
        entry.mode = Some((mode & 0xfff) as u32);
        entry.owner = Some(data.u32be(8)?);
        entry.group = Some(data.u32be(12)?);
        entry.links = Some(if data[4] == 1 { data.u16be(6)? as u32 } else { data.u32be(16)? });
        entry.times = Times {
            access: inode.time(32),
            change: inode.time(48),
            creation: inode.time(144).filter(|_| inode.has_version_3()),
            modification: inode.time(40),
            ..Times::default()
        };
        entry.attribute_names = self.attribute_names(&inode).unwrap_or_default();
        Ok(entry)
    }

    /// Reads the extents of a fork.
    fn extents(&self, format: u8, fork: &[u8], count: u64) -> io::Result<Vec<Extent>> {
        let mut extents = Vec::new();
        match format {
            EXTENTS_FORMAT => self.add_extents(fork.at(0, (count as usize).saturating_mul(16))?, &mut extents)?,
            TREE_FORMAT => {
                let maximum_count = fork.len().saturating_sub(4) / 16;
                for index in 0..fork.u16be(2)? as usize {
                    self.read_tree(fork.u64be(4 + maximum_count * 8 + index * 8)?, 1, &mut extents)?;
                }
            }
            _ => return Err(invalid("unsupported data format")),
        }
        Ok(extents)
    }

    fn add_extents(&self, records: &[u8], extents: &mut Vec<Extent>) -> io::Result<()> {
        for record in records.chunks_exact(16) {
            let (high, low) = (record.u64be(0)?, record.u64be(8)?);
            // The highest bit indicates blocks that have not been written.
            if high >> 63 == 0 {
                let block = (high & 0x1ff) << 43 | low >> 21;
                extents.push((high >> 9 & ((1 << 54) - 1), low & 0x1f_ffff, self.block_offset(block)));
            }
        }
        Ok(())
    }

    fn read_tree(&self, block: u64, depth: usize, extents: &mut Vec<Extent>) -> io::Result<()> {
        const MAXIMUM_DEPTH: usize = 10;
        let node = self.volume.read(self.block_offset(block), self.block_size as usize)?;
        let header_size = match node.at(0, 4)? {
            b"BMAP" => 24,
            b"BMA3" => 72,
            _ => return Err(invalid("invalid extents")),
        };
        if depth > MAXIMUM_DEPTH {
            return Err(invalid("invalid extents"));
        }
        let count = node.u16be(6)? as usize;
        if node.u16be(4)? == 0 {
            return self.add_extents(node.at(header_size, count * 16)?, extents);
        }
        let maximum_count = (node.len() - header_size) / 16;
        for index in 0..count {
            self.read_tree(node.u64be(header_size + maximum_count * 8 + index * 8)?, depth + 1, extents)?;
        }
        Ok(())
    }

    /// Reads the data of extents up to a size, blocks after that are not part of the data.
    fn read_extents(&self, extents: &[Extent], size: u64) -> io::Result<Data> {
        let parts: Vec<(u64, u64, u64)> = extents
            .iter()
            .map(|(first, count, offset)| (first.saturating_mul(self.block_size), count * self.block_size, *offset))
            .filter(|(offset, _, _)| *offset < size)
            .collect();
        self.volume.read_parts(&parts, size)
    }

    fn read_inode(&self, inode: &Inode) -> io::Result<Data> {
        const REALTIME: u16 = 1;
        const REMOTE_LINK_HEADER_SIZE: usize = 56;
        let (format, size, fork) = (inode.data[5], inode.size()?, inode.forks().0);
        if format == LOCAL_FORMAT {
            return Ok(Data::Owned(fork.at(0, size as usize)?.to_vec()));
        }
        if inode.data.u16be(90)? & REALTIME != 0 {
            return Err(invalid("files on a realtime device are not supported"));
        }
        let extents = self.extents(format, fork, inode.extents)?;
        let is_link = inode.data.u16be(2)? >> 12 == 10;
        if !is_link || !self.has_checksums {
            return self.read_extents(&extents, size);
        }
        // Every block of a link starts with a header.
        let mut link = Vec::new();
        for (_, count, offset) in extents {
            for index in 0..count {
                let block = self.volume.read(offset + index * self.block_size, self.block_size as usize)?;
                link.extend_from_slice(block.at(REMOTE_LINK_HEADER_SIZE, block.u32be(8)? as usize)?);
            }
        }
        link.truncate(size as usize);
        Ok(Data::Owned(link))
    }

    /// Returns the names and inode numbers of the files in a directory.
    fn read_directory(&self, inode: &Inode) -> io::Result<Vec<(String, u64)>> {
        let type_size = self.has_file_types as usize;
        let to_name = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
        let mut entries = Vec::new();
        if inode.data[5] == LOCAL_FORMAT {
            let fork = inode.forks().0;
            let has_large_numbers = fork.byte(1)? != 0;
            let number_size = if has_large_numbers { 8 } else { 4 };
            let mut offset = 2 + number_size;
            for _ in 0..fork[0] {
                let size = fork.byte(offset)? as usize;
                let name = fork.at(offset + 3, size)?;
                offset += 3 + size + type_size;
                let number = if has_large_numbers { fork.u64be(offset)? } else { fork.u32be(offset)? as u64 };
                offset += number_size;
                entries.push((to_name(name), number));
            }
            return Ok(entries);
        }
        let extents = self.extents(inode.data[5], inode.forks().0, inode.extents)?;
        let data = self.read_extents(&extents, inode.size()?)?;
        for block in data.chunks_exact(self.directory_block_size) {
            let (mut offset, has_index) = match block.at(0, 4)? {
                b"XD2B" => (16, true),
                b"XD2D" => (16, false),
                b"XDB3" => (64, true),
                b"XDD3" => (64, false),
                _ => continue,
            };
            let index_size = if has_index { 8 + block.u32be(block.len() - 8)? as usize * 8 } else { 0 };
            let end = block.len().saturating_sub(index_size);
            while offset + 8 <= end {
                if block.u16be(offset)? == 0xffff {
                    let size = block.u16be(offset + 2)? as usize;
                    if size == 0 {
                        break;
                    }
                    offset += size;
                    continue;
                }
                let size = block.byte(offset + 8)? as usize;
                let name = block.at(offset + 9, size)?;
                if !matches!(name, b"." | b"..") {
                    entries.push((to_name(name), block.u64be(offset)?));
                }
                offset += (9 + size + type_size + 2).next_multiple_of(8);
            }
        }
        Ok(entries)
    }

    fn attribute_names(&self, inode: &Inode) -> io::Result<Vec<String>> {
        // Names in blocks are sorted by their hash.
        let mut names = Vec::new();
        let mut add = |hash: u32, flags: u8, name: &[u8]| {
            // Names are equal to those of Plaso.
            let prefix = match flags & 0x7e {
                0 => "user.",
                2 => "trusted.",
                4 => "secure.",
                _ => return,
            };
            names.push((hash, format!("{}{}", prefix, String::from_utf8_lossy(name))));
        };
        let fork = inode.forks().1;
        if fork.is_empty() {
            return Ok(Vec::new());
        }
        let format = inode.data[83];
        if format == LOCAL_FORMAT {
            let mut offset = 4;
            for _ in 0..fork.byte(2)? {
                let (name_size, value_size) = (fork.byte(offset)? as usize, fork.byte(offset + 1)? as usize);
                add(0, fork.byte(offset + 2)?, fork.at(offset + 3, name_size)?);
                offset += 3 + name_size + value_size;
            }
            return Ok(names.into_iter().map(|(_, name)| name).collect());
        }
        for (_, count, offset) in self.extents(format, fork, inode.attribute_extents)? {
            for index in 0..count {
                let block = self.volume.read(offset + index * self.block_size, self.block_size as usize)?;
                let (count_offset, entries_offset) = match block.u16be(8)? {
                    0xfbee if !self.has_checksums => (12, 32),
                    0x3bee if self.has_checksums => (56, 80),
                    _ => continue,
                };
                for entry in block.at(entries_offset, block.u16be(count_offset)? as usize * 8)?.chunks_exact(8) {
                    const LOCAL_VALUE: u8 = 1;
                    let (offset, flags) = (entry.u16be(4)? as usize, entry[6]);
                    let size_offset = offset + if flags & LOCAL_VALUE != 0 { 2 } else { 8 };
                    add(entry.u32be(0)?, flags, block.at(size_offset + 1, block.byte(size_offset)? as usize)?);
                }
            }
        }
        names.sort_by_key(|(hash, _)| *hash);
        Ok(names.into_iter().map(|(_, name)| name).collect())
    }
}

fn root_directory(file_system: Arc<XfsFileSystem>) -> Entry {
    let root = file_system.root;
    let mut entry = Entry::new(file_system, "/".to_owned(), Kind::Directory);
    entry.inode = Some(root);
    entry
}

impl FileSystem for XfsFileSystem {
    fn type_indicator(&self) -> &'static str {
        "XFS"
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.volume.path_spec)
    }

    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        let inode = self.inode(directory.inode.ok_or(io::ErrorKind::NotFound)?)?;
        let mut entries = Vec::new();
        for (name, number) in self.read_directory(&inode)? {
            let path = format!("{}/{}", directory.path.trim_end_matches('/'), name);
            // The other files are still processed when one is corrupted.
            match self.entry(number, path) {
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
        self.read_inode(&self.inode(entry.inode.ok_or(io::ErrorKind::NotFound)?)?)
    }

    fn link(&self, entry: &Entry) -> Option<String> {
        let data = self.read(entry).ok().filter(|_| entry.kind == Kind::Link)?;
        Some(String::from_utf8_lossy(&data).into_owned())
    }
}
