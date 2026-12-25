//! OLE compound files.

use crate::bytes::{utf16z, Bytes};

type Result<T> = std::result::Result<T, String>;

const HEADER_SIZE: usize = 512;
const NO_STREAM: u32 = 0xffff_ffff;
const LAST_SECTOR: u32 = 0xffff_fffa;

pub struct Item {
    pub name: String,
    pub size: u64,
    pub creation_time: u64,
    pub modification_time: u64,
    pub children: Vec<Item>,
    first_sector: u32,
}

pub struct CompoundFile<'a> {
    data: &'a [u8],
    sector_size: usize,
    mini_sector_size: usize,
    mini_stream_cutoff: u64,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_stream: Vec<u8>,
    pub root: Item,
}

fn integers(data: &[u8]) -> impl Iterator<Item = u32> + '_ {
    data.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()))
}

/// Concatenates a chain of sectors.
fn read_chain(data: &[u8], table: &[u32], first: u32, size: usize, base: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut sector = first;
    // The number of sectors is limited since a corrupted chain can be a loop.
    for _ in 0..table.len() {
        if sector >= LAST_SECTOR {
            break;
        }
        let content = data.tail(base + sector as usize * size);
        out.extend_from_slice(&content[..size.min(content.len())]);
        match table.get(sector as usize) {
            Some(next) => sector = *next,
            None => break,
        }
    }
    out
}

impl<'a> CompoundFile<'a> {
    pub fn open(data: &'a [u8]) -> Result<CompoundFile<'a>> {
        let header = data.at(0, HEADER_SIZE)?;
        let (shift, mini_shift) = (header.u16(30)?, header.u16(32)?);
        if !(7..=16).contains(&shift) || mini_shift > shift {
            return Err("invalid sector size".into());
        }
        let sector_size = 1usize << shift;
        let sector = |index: u32| data.at((index as usize + 1) * sector_size, sector_size);

        let mut fat_sectors: Vec<u32> = integers(&header[76..]).collect();
        let mut next = header.u32(68)?;
        for _ in 0..header.u32(72)?.min(data.len() as u32 / 512) {
            if next >= LAST_SECTOR {
                break;
            }
            let mut table: Vec<u32> = integers(sector(next)?).collect();
            next = table.pop().unwrap_or(NO_STREAM);
            fat_sectors.extend(table);
        }
        let mut fat = Vec::new();
        for index in fat_sectors.into_iter().filter(|s| *s < LAST_SECTOR) {
            fat.extend(integers(sector(index)?));
        }
        let chain = |first| read_chain(data, &fat, first, sector_size, sector_size);
        let directory = chain(header.u32(48)?);
        let mini_fat = integers(&chain(header.u32(60)?)).collect();
        let is_large = header.u16(26)? >= 4;
        let mut visited = vec![false; directory.len() / 128];
        let root = read_items(&directory, 0, is_large, &mut visited).into_iter().next().ok_or("missing root item")?;
        let mini_stream = chain(root.first_sector);
        Ok(CompoundFile {
            data,
            sector_size,
            mini_sector_size: 1 << mini_shift,
            mini_stream_cutoff: header.u32(56)? as u64,
            fat,
            mini_fat,
            mini_stream,
            root,
        })
    }

    pub fn read(&self, item: &Item) -> Vec<u8> {
        let mut data = if item.size < self.mini_stream_cutoff {
            read_chain(&self.mini_stream, &self.mini_fat, item.first_sector, self.mini_sector_size, 0)
        } else {
            read_chain(self.data, &self.fat, item.first_sector, self.sector_size, self.sector_size)
        };
        data.truncate(item.size as usize);
        data
    }
}

/// Reads a directory entry, its siblings and everything below, sorted by name.
fn read_items(directory: &[u8], index: u32, is_large: bool, visited: &mut [bool]) -> Vec<Item> {
    let mut items = Vec::new();
    let Ok(entry) = directory.at(index as usize * 128, 128) else { return items };
    if std::mem::replace(&mut visited[index as usize], true) {
        return items;
    }
    let integer = |offset| entry.u32(offset).unwrap_or(NO_STREAM);
    let long = |offset| entry.u64(offset).unwrap_or(0);
    items.extend(read_items(directory, integer(68), is_large, visited));
    items.push(Item {
        name: utf16z(&entry[..64]),
        size: if is_large { long(120) } else { integer(120) as u64 },
        creation_time: long(100),
        modification_time: long(108),
        children: read_items(directory, integer(76), is_large, visited),
        first_sector: integer(116),
    });
    items.extend(read_items(directory, integer(72), is_large, visited));
    items
}
