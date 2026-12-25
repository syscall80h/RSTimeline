//! FAT12, FAT16, FAT32 and exFAT file systems.

use std::io;
use std::sync::{Arc, Mutex};

use rustc_hash::FxHashMap;

use crate::bytes::{utf16, Bytes};
use crate::datetime::{days_from_civil, Dt};
use crate::image::Volume;
use crate::vfs::{Data, Entry, FileSystem, Kind, Times};

const ENTRY_SIZE: usize = 32;
const DIRECTORY: u16 = 0x10;

pub struct FatFileSystem {
    volume: Volume,
    is_exfat: bool,
    cluster_size: u64,
    /// Offset of the second cluster, which is the first one with data.
    data_offset: u64,
    /// The next cluster of every cluster.
    table: Vec<u32>,
    /// Clusters from this value on indicate the end of a file.
    end_of_chain: u32,
    root: Location,
    /// Locations of the files that were listed by identifier.
    locations: Mutex<FxHashMap<u64, Location>>,
}

/// Location of the data of a file.
#[derive(Clone, Copy)]
enum Location {
    /// The root directory of FAT12 and FAT16: offset and size.
    Fixed(u64, u64),
    /// First cluster, size and if the clusters are contiguous.
    Clusters(u32, u64, bool),
}

/// Entry of a directory.
struct Item {
    name: String,
    /// Offset of the entry in the volume.
    identifier: u64,
    attributes: u16,
    location: Location,
    size: u64,
    times: Times,
}

fn invalid(error: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl FatFileSystem {
    pub fn is_supported(data: &[u8]) -> bool {
        let has = |offset, signature: &[u8]| data.at(offset, signature.len()).is_ok_and(|data| data == signature);
        has(3, b"EXFAT   ") || has(510, b"\x55\xaa") && (has(54, b"FAT12   ") || has(54, b"FAT16   ") || has(82, b"FAT32   "))
    }

    /// Opens the file system and returns its root directory.
    pub fn open(volume: Volume) -> io::Result<Entry> {
        const LAST_FAT12_CLUSTER: u64 = 4085;
        const LAST_FAT16_CLUSTER: u64 = 65525;
        let boot = volume.read(0, 512)?;
        let is_exfat = &boot[3..11] == b"EXFAT   ";
        let (sector_size, cluster_size, table_offset, table_size, data_offset, root);
        let bits;
        if is_exfat {
            sector_size = 1 << boot[108].min(12);
            cluster_size = sector_size << boot[109].min(16);
            table_offset = boot.u32(80)? as u64 * sector_size;
            table_size = boot.u32(84)? as u64 * sector_size;
            data_offset = boot.u32(88)? as u64 * sector_size;
            root = Location::Clusters(boot.u32(96)?, u64::MAX, false);
            bits = 32;
        } else {
            sector_size = boot.u16(11)? as u64;
            cluster_size = sector_size * boot[13] as u64;
            let small_table_size = boot.u16(22)? as u64;
            let sectors_per_table = if small_table_size == 0 { boot.u32(36)? as u64 } else { small_table_size };
            table_offset = boot.u16(14)? as u64 * sector_size;
            table_size = sectors_per_table * sector_size;
            let root_offset = table_offset + boot[16] as u64 * table_size;
            let root_size = boot.u16(17)? as u64 * ENTRY_SIZE as u64;
            data_offset = root_offset + root_size.next_multiple_of(sector_size.max(1));
            let is_fat32 = small_table_size == 0;
            root = match is_fat32 {
                true => Location::Clusters(boot.u32(44)?, u64::MAX, false),
                false => Location::Fixed(root_offset, root_size),
            };
            let small_size = boot.u16(19)? as u64;
            let size = if small_size == 0 { boot.u32(32)? as u64 } else { small_size } * sector_size;
            bits = match size.saturating_sub(data_offset) / cluster_size.max(1) {
                _ if is_fat32 => 32,
                ..LAST_FAT12_CLUSTER => 12,
                ..LAST_FAT16_CLUSTER => 16,
                _ => 32,
            };
        }
        if cluster_size == 0 || table_size > volume.size {
            return Err(invalid("invalid FAT boot sector"));
        }
        let table = volume.read(table_offset, table_size as usize)?;
        let (table, end_of_chain) = match bits {
            12 => {
                let entry = |index: usize| {
                    let value = table.u16(index * 3 / 2).unwrap_or(0) as u32;
                    if index % 2 == 0 { value & 0xfff } else { value >> 4 }
                };
                ((0..table.len() * 2 / 3).map(entry).collect(), 0xff7)
            }
            16 => (table.chunks_exact(2).map(|entry| u16::from_le_bytes([entry[0], entry[1]]) as u32).collect(), 0xfff7),
            _ => {
                let mask = if is_exfat { u32::MAX } else { 0x0fff_ffff };
                let entry = |entry: &[u8]| entry.u32(0).unwrap_or(0) & mask;
                (table.chunks_exact(4).map(entry).collect(), mask - 8)
            }
        };
        let file_system = FatFileSystem { volume, is_exfat, cluster_size, data_offset, table, end_of_chain, root, locations: Mutex::default() };
        Ok(Entry::new(Arc::new(file_system), "\\".to_owned(), Kind::Directory))
    }

    /// Reads data and returns the offsets of its parts in the volume: the offset in the data, size and location.
    fn read_location(&self, location: Location) -> io::Result<(Data, Vec<(u64, u64, u64)>)> {
        let (first, size, is_contiguous) = match location {
            Location::Fixed(offset, size) => return Ok((Data::Owned(self.volume.read(offset, size as usize)?), vec![(0, size, offset)])),
            Location::Clusters(first, size, is_contiguous) => (first, size, is_contiguous),
        };
        let offset = |cluster: u32| self.data_offset + (cluster as u64).saturating_sub(2) * self.cluster_size;
        let mut parts: Vec<(u64, u64, u64)> = Vec::new();
        if is_contiguous {
            parts.push((0, size, offset(first)));
        } else {
            let (mut cluster, mut end) = (first, 0);
            while (2..self.end_of_chain).contains(&cluster) && end < size {
                // A loop in the table is noticed by a file that is larger than the volume.
                if end > self.volume.size {
                    return Err(invalid("invalid cluster chain"));
                }
                match parts.last_mut().filter(|part| part.2 + part.1 == offset(cluster)) {
                    Some(part) => part.1 += self.cluster_size,
                    None => parts.push((end, self.cluster_size, offset(cluster))),
                }
                end += self.cluster_size;
                cluster = *self.table.get(cluster as usize).ok_or_else(|| invalid("invalid cluster"))?;
            }
        }
        let total = parts.iter().map(|part| part.1).sum::<u64>().min(size);
        // The size is unknown for directories.
        let size = if size == u64::MAX { total } else { size };
        Ok((self.volume.read_parts(&parts, size)?, parts))
    }

    fn read_directory(&self, location: Location) -> io::Result<Vec<Item>> {
        let (data, parts) = self.read_location(location)?;
        let identifier = |offset: usize| {
            let part = parts.iter().rfind(|part| part.0 <= offset as u64).copied().unwrap_or_default();
            part.2 + offset as u64 - part.0
        };
        if self.is_exfat { read_exfat_directory(&data, identifier) } else { read_fat_directory(&data, identifier) }
    }

    fn entry(self: &Arc<Self>, directory: &Entry, item: &Item) -> Entry {
        let kind = match item.attributes {
            attributes if attributes & DIRECTORY != 0 => Kind::Directory,
            attributes if attributes & 0x40 != 0 => Kind::Device,
            _ => Kind::File,
        };
        let path = format!("{}\\{}", directory.path.trim_end_matches('\\'), item.name);
        let mut entry = Entry::new(self.clone(), path, kind);
        entry.size = Some(item.size);
        entry.inode = Some(item.identifier);
        entry.times = item.times.clone();
        self.locations.lock().unwrap().insert(item.identifier, item.location);
        entry
    }

    fn location(&self, entry: &Entry) -> Location {
        entry.inode.and_then(|identifier| self.locations.lock().unwrap().get(&identifier).copied()).unwrap_or(self.root)
    }
}

/// Converts a FAT date and time with a fraction of 10 milliseconds, both in the time zone of the system.
fn date_time(date: u16, time: u16, fraction: u8, utc_offset: u8) -> Option<Dt> {
    let (year, month, day) = (1980 + (date >> 9) as i64, (date >> 5 & 15) as i32, (date & 31) as i32);
    if date == 0 {
        return None;
    }
    let days = days_from_civil(year, month, day) - days_from_civil(1980, 1, 1);
    let seconds = days * 86400 + (time >> 11) as i64 * 3600 + (time >> 5 & 63) as i64 * 60 + (time & 31) as i64 * 2;
    // The time zone is valid when the most significant bit is set, the others are a signed number of quarters.
    let quarters = if utc_offset & 0x80 != 0 { ((utc_offset << 1) as i8 >> 1) as i64 } else { 0 };
    Some(Dt::fat_timestamp((seconds - quarters * 900) * 100 + fraction as i64))
}

fn read_fat_directory(data: &[u8], identifier: impl Fn(usize) -> u64) -> io::Result<Vec<Item>> {
    const LONG_NAME: u8 = 0x0f;
    const VOLUME_LABEL: u8 = 0x08;
    let mut items = Vec::new();
    let mut long_name: Vec<Vec<u8>> = Vec::new();
    for (index, item) in data.chunks_exact(ENTRY_SIZE).enumerate() {
        match item[0] {
            0 => break,
            0xe5 => {
                long_name.clear();
                continue;
            }
            _ => {}
        }
        if item[11] == LONG_NAME {
            // The parts of a long name are stored from the last to the first.
            if item[0] & 0x40 != 0 {
                long_name.clear();
            }
            long_name.push([&item[1..11], &item[14..26], &item[28..32]].concat());
            continue;
        }
        let parts = std::mem::take(&mut long_name);
        if item[11] & 0x58 == VOLUME_LABEL || item[0] == b'.' {
            continue;
        }
        let name = match parts.is_empty() {
            true => short_name(item),
            false => {
                let name = utf16(&parts.into_iter().rev().collect::<Vec<_>>().concat());
                name.split(['\0', '\u{ffff}']).next().unwrap_or("").to_owned()
            }
        };
        let cluster = (item.u16(20)? as u32) << 16 | item.u16(26)? as u32;
        let is_directory = item[11] as u16 & DIRECTORY != 0;
        let size = item.u32(28)? as u64;
        items.push(Item {
            name,
            identifier: identifier(index * ENTRY_SIZE),
            attributes: item[11] as u16,
            location: Location::Clusters(cluster, if is_directory { u64::MAX } else { size }, false),
            size,
            times: Times {
                creation: date_time(item.u16(16)?, item.u16(14)?, item[13], 0),
                modification: date_time(item.u16(24)?, item.u16(22)?, 0, 0).map(|time| time.precision("2s")),
                access: date_time(item.u16(18)?, 0, 0, 0).map(|time| time.precision("1d")),
                ..Default::default()
            },
        });
    }
    Ok(items)
}

fn short_name(item: &[u8]) -> String {
    // The code page is unknown, only the characters of ASCII are certain.
    let decode = |byte: &u8| if byte.is_ascii() { *byte as char } else { char::REPLACEMENT_CHARACTER };
    let part = |bytes: &[u8], is_lower: bool| {
        let text: String = bytes.iter().map(decode).collect();
        if is_lower { text.trim_end().to_lowercase() } else { text.trim_end().to_owned() }
    };
    let (name, extension) = (part(&item[..8], item[12] & 8 != 0), part(&item[8..11], item[12] & 16 != 0));
    if extension.is_empty() { name } else { format!("{}.{}", name, extension) }
}

fn read_exfat_directory(data: &[u8], identifier: impl Fn(usize) -> u64) -> io::Result<Vec<Item>> {
    const FILE: u8 = 0x85;
    const STREAM: u8 = 0xc0;
    const NAME: u8 = 0xc1;
    const CONTIGUOUS: u8 = 2;
    let mut items: Vec<Item> = Vec::new();
    let mut name = Vec::new();
    let mut name_size = 0;
    for (index, item) in data.chunks_exact(ENTRY_SIZE).enumerate() {
        match (item[0], items.last_mut()) {
            (0, _) => break,
            (FILE, _) => {
                let time = |offset: usize, fraction, utc_offset| -> io::Result<Option<Dt>> {
                    Ok(date_time(item.u16(offset + 2)?, item.u16(offset)?, fraction, utc_offset))
                };
                items.push(Item {
                    name: String::new(),
                    identifier: identifier(index * ENTRY_SIZE),
                    attributes: item.u16(4)?,
                    location: Location::Clusters(0, 0, false),
                    size: 0,
                    times: Times {
                        creation: time(8, item[20], item[22])?,
                        modification: time(12, item[21], item[23])?,
                        access: time(16, 0, item[24])?.map(|time| time.precision("2s")),
                        ..Default::default()
                    },
                });
            }
            (STREAM, Some(last)) => {
                name.clear();
                name_size = item[3] as usize * 2;
                last.size = item.u64(24)?;
                last.location = Location::Clusters(item.u32(20)?, last.size, item[1] & CONTIGUOUS != 0);
            }
            (NAME, Some(last)) => {
                name.extend_from_slice(&item[2..]);
                last.name = utf16(&name[..name.len().min(name_size)]);
            }
            _ => {}
        }
    }
    items.retain(|item| !item.name.is_empty());
    Ok(items)
}

impl FileSystem for FatFileSystem {
    fn type_indicator(&self) -> &'static str {
        "FAT"
    }

    fn separator(&self) -> char {
        '\\'
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.volume.path_spec)
    }

    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        let items = self.read_directory(self.location(directory))?;
        Ok(items.iter().map(|item| self.entry(directory, item)).collect())
    }

    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        let mut entry = Entry::new(self.clone(), "\\".to_owned(), Kind::Directory);
        for name in path.split('\\').filter(|name| !name.is_empty()) {
            entry = entry.list().ok()?.into_iter().find(|child| child.name().to_lowercase() == name.to_lowercase())?;
        }
        Some(entry)
    }

    fn read(&self, entry: &Entry) -> io::Result<Data> {
        Ok(self.read_location(self.location(entry))?.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_date_time() {
        // 2010-08-12 21:06:32
        let time = |utc_offset| date_time(0x3d0c, 0xa8d0, 0, utc_offset).unwrap().micros();
        assert_eq!(time(0), Some(1_281_647_192_000_000));
        // One hour ahead of UTC and one hour behind it.
        assert_eq!(time(0x84), Some(1_281_643_592_000_000));
        assert_eq!(time(0xfc), Some(1_281_650_792_000_000));
        assert!(date_time(0, 0, 0, 0).is_none());
    }
}
