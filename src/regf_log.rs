//! Transaction logs of Windows NT Registry files.

use crate::bytes::Bytes;
use crate::vfs::{Data, Entry, Kind};

const HEADER_SIZE: usize = 4096;
/// Size of the header of a log, and unit of the pages in the old format.
const SECTOR_SIZE: usize = 512;
const ENTRY_HEADER_SIZE: usize = 40;

/// Changes of an entry in a log since Windows 8.1.
struct LogEntry<'a> {
    sequence: u32,
    bins_size: usize,
    /// Offsets in the hive bins with the new data.
    pages: Vec<(usize, &'a [u8])>,
}

pub enum Recovery {
    /// All changes were written to the file.
    Clean,
    Recovered(Vec<u8>),
    /// Changes are missing and there is no log with them.
    Dirty,
}

/// Applies the transaction logs next to a registry file.
pub fn recover_file(file: &Entry, data: &[u8]) -> Recovery {
    if !is_dirty(data) {
        return Recovery::Clean;
    }
    // The case of the names can differ, such as "NTUSER.DAT" and "ntuser.dat.LOG1".
    let names = [".log1", ".log2", ".log"].map(|extension| file.name().to_lowercase() + extension);
    let directory = file.fs.clone().lookup(file.parent());
    let entries = directory.and_then(|directory| directory.list().ok()).unwrap_or_default();
    let is_log = |entry: &&Entry| {
        entry.kind == Kind::File && entry.stream.is_none() && names.contains(&entry.name().to_lowercase())
    };
    let logs: Vec<Data> = entries.iter().filter(is_log).filter_map(|entry| entry.read().ok()).collect();
    let logs: Vec<&[u8]> = logs.iter().map(|log| &log[..]).collect();
    recover(data, &logs).map_or(Recovery::Dirty, Recovery::Recovered)
}

fn has_valid_checksum(header: &[u8]) -> bool {
    let Ok(words) = header.at(0, SECTOR_SIZE) else { return false };
    let checksum = (0..127).fold(0, |sum, index| sum ^ words.u32(index * 4).unwrap_or(0));
    let checksum = match checksum {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        _ => checksum,
    };
    words.u32(508) == Ok(checksum)
}

fn is_dirty(data: &[u8]) -> bool {
    data.starts_with(b"regf") && data.len() >= HEADER_SIZE && (data.u32(4) != data.u32(8) || !has_valid_checksum(data))
}

/// Applies the logs to a registry file, returns nothing when none of them is usable.
fn recover(data: &[u8], logs: &[&[u8]]) -> Option<Vec<u8>> {
    let is_valid = has_valid_checksum(data);
    let first_sequence = if is_valid { data.u32(8).ok()? } else { 0 };
    let maximum_size = data.len() + logs.iter().map(|log| log.len()).sum::<usize>();
    let mut out = data.to_vec();
    if !is_valid {
        let header = logs.iter().filter(|log| log.starts_with(b"regf") && has_valid_checksum(log));
        out[..SECTOR_SIZE].copy_from_slice(&header.max_by_key(|log| log.u32(4).unwrap_or(0))?[..SECTOR_SIZE]);
    }

    let mut chains: Vec<Vec<LogEntry>> = logs.iter().map(|log| read_entries(log, first_sequence)).collect();
    chains.retain(|chain| !chain.is_empty());
    chains.sort_by_key(|chain| chain[0].sequence);
    let mut last_sequence = None;
    for entry in chains.iter().flatten() {
        // Logs are reused, hence what does not continue the sequence is older.
        if last_sequence.is_some_and(|last: u32| entry.sequence != last.wrapping_add(1)) {
            break;
        }
        let size = HEADER_SIZE + entry.bins_size;
        if size > maximum_size || entry.pages.iter().any(|(offset, page)| offset + page.len() > entry.bins_size) {
            break;
        }
        if size > out.len() {
            out.resize(size, 0);
        }
        for (offset, page) in &entry.pages {
            out[HEADER_SIZE + offset..][..page.len()].copy_from_slice(page);
        }
        last_sequence = Some(entry.sequence);
    }
    if last_sequence.is_some() {
        return Some(out);
    }

    // The old format contains all changes since the file was last written.
    let mut old_logs: Vec<&&[u8]> = logs
        .iter()
        .filter(|log| log.at(SECTOR_SIZE, 4) == Ok(b"DIRT") && has_valid_checksum(log))
        .filter(|log| log.u32(4) == log.u32(8) && log.u32(4).is_ok_and(|sequence| sequence >= first_sequence))
        .collect();
    old_logs.sort_by_key(|log| std::cmp::Reverse(log.u32(4).unwrap_or(0)));
    old_logs.into_iter().find_map(|log| apply_old_log(out.clone(), log, maximum_size))
}

/// Reads the entries that continue the sequence of the first one.
fn read_entries(log: &[u8], first_sequence: u32) -> Vec<LogEntry<'_>> {
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut offset = SECTOR_SIZE;
    while let Some((entry, size)) = read_entry(log.tail(offset)) {
        if entries.last().is_some_and(|last| entry.sequence != last.sequence.wrapping_add(1)) {
            break;
        }
        offset += size;
        entries.push(entry);
    }
    entries.retain(|entry| entry.sequence >= first_sequence);
    entries
}

fn read_entry(data: &[u8]) -> Option<(LogEntry<'_>, usize)> {
    if !data.starts_with(b"HvLE") {
        return None;
    }
    let size = data.u32(4).ok()? as usize;
    let data = data.at(0, size).ok()?;
    let is_valid = data.u64(24).ok()? == marvin32(data.get(ENTRY_HEADER_SIZE..)?) && data.u64(32) == Ok(marvin32(&data[..32]));
    let bins_size = data.u32(16).ok()? as usize;
    if !is_valid || bins_size % 4096 != 0 {
        return None;
    }
    let count = data.u32(20).ok()? as usize;
    let mut position = ENTRY_HEADER_SIZE.checked_add(count.checked_mul(8)?)?;
    let mut pages = Vec::new();
    for reference in data.get(ENTRY_HEADER_SIZE..position)?.chunks_exact(8) {
        let (offset, size) = (reference.u32(0).ok()? as usize, reference.u32(4).ok()? as usize);
        pages.push((offset, data.at(position, size).ok()?));
        position += size;
    }
    Some((LogEntry { sequence: data.u32(12).ok()?, bins_size, pages }, size))
}

/// Applies a log from before Windows 8.1: a bitmap of the changed sectors with their data.
fn apply_old_log(mut out: Vec<u8>, log: &[u8], maximum_size: usize) -> Option<Vec<u8>> {
    let bins_size = log.u32(40).ok()? as usize;
    let size = HEADER_SIZE + bins_size;
    if size > maximum_size {
        return None;
    }
    if size > out.len() {
        out.resize(size, 0);
    }
    let bitmap = log.at(SECTOR_SIZE + 4, bins_size / SECTOR_SIZE / 8).ok()?;
    let mut position = (SECTOR_SIZE + 4 + bitmap.len()).next_multiple_of(SECTOR_SIZE);
    for index in (0..bitmap.len() * 8).filter(|index| bitmap[index / 8] >> (index % 8) & 1 != 0) {
        let sector = log.at(position, SECTOR_SIZE).ok()?;
        out.get_mut(HEADER_SIZE + index * SECTOR_SIZE..)?.get_mut(..SECTOR_SIZE)?.copy_from_slice(sector);
        position += SECTOR_SIZE;
    }
    Some(out)
}

/// Marvin32 hash with the seed of the registry.
fn marvin32(data: &[u8]) -> u64 {
    let (mut low, mut high) = (0x7a4e_55c5u32, 0x82ef_4d88u32);
    let mut mix = |value: u32| {
        low = low.wrapping_add(value);
        high ^= low;
        low = low.rotate_left(20).wrapping_add(high);
        high = high.rotate_left(9) ^ low;
        low = low.rotate_left(27).wrapping_add(high);
        high = high.rotate_left(19);
    };
    let words = data.chunks_exact(4);
    let mut last = [0; 4];
    let rest = words.remainder();
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = 0x80;
    words.for_each(|word| mix(u32::from_le_bytes(word.try_into().unwrap())));
    mix(u32::from_le_bytes(last));
    mix(0);
    (high as u64) << 32 | low as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(primary: u32, secondary: u32, size: usize) -> Vec<u8> {
        let mut data = vec![0; size];
        data[..4].copy_from_slice(b"regf");
        data[4..8].copy_from_slice(&primary.to_le_bytes());
        data[8..12].copy_from_slice(&secondary.to_le_bytes());
        data[40..44].copy_from_slice(&4096u32.to_le_bytes());
        let checksum = (0..127).fold(0, |sum, index| sum ^ data.u32(index * 4).unwrap());
        data[508..512].copy_from_slice(&checksum.to_le_bytes());
        data
    }

    /// Creates an entry that fills a page with a value.
    fn entry(sequence: u32, bins_size: u32, offset: u32, value: u8) -> Vec<u8> {
        let mut data = b"HvLE".to_vec();
        for number in [48 + 4096, 0, sequence, bins_size, 1, 0, 0, 0, 0, offset, 4096] {
            data.extend_from_slice(&u32::to_le_bytes(number));
        }
        data.resize(48 + 4096, value);
        let hash = marvin32(&data[40..]);
        data[24..32].copy_from_slice(&hash.to_le_bytes());
        let hash = marvin32(&data[..32]);
        data[32..40].copy_from_slice(&hash.to_le_bytes());
        data
    }

    #[test]
    fn hash_of_log_entry() {
        // The first 32 bytes of an entry written by Windows 11.
        let data = b"\x48\x76\x4c\x45\x00\xce\x00\x00\x01\x00\x00\x00\x45\x02\x00\x00\x00\xc0\xd2\x00\x0a\x00\x00\x00\x18\x50\xba\x33\x51\xc7\xec\x24";
        assert_eq!(marvin32(data), u64::from_le_bytes(*b"\x82\x58\xcd\x7b\x1d\x6f\xa8\xbb"));
    }

    #[test]
    fn entries_are_applied_in_sequence() {
        assert!(!is_dirty(&header(5, 5, 8192)));
        let hive = header(6, 5, 8192);
        assert!(is_dirty(&hive));
        // The hive grows, the entry with number 3 is a remnant.
        let second = [header(8, 8, 512), entry(8, 8192, 4096, 8), entry(3, 4096, 0, 3)].concat();
        let first = [header(6, 6, 512), entry(6, 4096, 0, 6), entry(7, 4096, 0, 7), entry(2, 4096, 0, 2)].concat();
        let out = recover(&hive, &[&second, &first]).unwrap();
        assert_eq!((out.len(), out[4096], out[8191], out[8192], out[12287]), (12288, 7, 7, 8, 8));

        // Older or damaged entries are not used.
        assert!(recover(&hive, &[&[header(4, 4, 512), entry(4, 4096, 0, 4)].concat()]).is_none());
        let mut damaged = first.clone();
        *damaged.get_mut(512 + 4144 + 100).unwrap() ^= 1;
        assert_eq!(recover(&hive, &[&damaged, &second]).unwrap()[4096], 6);
        assert!(recover(&hive, &[]).is_none());
    }

    #[test]
    fn old_log() {
        let mut log = header(6, 6, 1024);
        log[512..516].copy_from_slice(b"DIRT");
        // The second and last sector.
        log[516] = 0x82;
        log.extend([[1; 512], [2; 512]].concat());
        let out = recover(&header(6, 5, 8192), &[&log]).unwrap();
        assert_eq!([0, 512, 1023, 1024, 3583, 3584, 4095].map(|offset| out[4096 + offset]), [0, 1, 1, 0, 0, 2, 2]);
    }
}
