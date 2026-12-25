//! ISO 9660 file systems, with the names of the Joliet and Rock Ridge extensions.

use std::io;
use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::bytes::{utf16be, Bytes};
use crate::datetime::{days_from_civil, Dt, Kind as TimeKind};
use crate::image::Volume;
use crate::vfs::{Data, Entry, FileSystem, Kind};

const SECTOR_SIZE: usize = 2048;
const DESCRIPTORS_OFFSET: u64 = 16 * SECTOR_SIZE as u64;
const ROOT_DIRECTORY: u64 = 0;

struct File {
    path_name: String,
    /// Offset in the file, size and location of the extents.
    extents: Vec<(u64, u64, u64)>,
    size: u64,
    is_directory: bool,
    creation_time: Option<Dt>,
}

pub struct IsoFileSystem {
    volume: Volume,
    /// The files by inode number.
    files: Vec<File>,
    /// Inode numbers of the files by the offset of the directory that contains them.
    directories: FxHashMap<u64, Vec<u64>>,
}

fn invalid(error: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Converts a recording time, which has an offset from UTC in units of 15 minutes.
fn recording_time(data: &[u8]) -> Option<Dt> {
    let [year, month, day, hours, minutes, seconds, offset] = *data else { return None };
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let days = days_from_civil(1900 + year as i64, month as i32, day as i32);
    let time = days * 86400 + hours as i64 * 3600 + minutes as i64 * 60 + seconds as i64;
    Some(Dt::int(TimeKind::Tsk, time - offset as i8 as i64 * 900))
}

/// Returns the extent of a record, extended attributes are stored in front of the data.
fn extent(record: &[u8]) -> io::Result<(u64, u64, u64)> {
    Ok((0, record.u32(10)? as u64, (record.u32(2)? as u64 + record[1] as u64) * SECTOR_SIZE as u64))
}

impl IsoFileSystem {
    pub fn is_supported(volume: &Volume) -> bool {
        volume.read(DESCRIPTORS_OFFSET, 6).is_ok_and(|data| &data[1..] == b"CD001")
    }

    /// Opens the file system and returns its root directory.
    pub fn open(volume: Volume) -> io::Result<Entry> {
        const MAXIMUM_DESCRIPTORS: u64 = 64;
        let mut primary = None;
        let mut joliet = None;
        for index in 0..MAXIMUM_DESCRIPTORS {
            let descriptor = volume.read(DESCRIPTORS_OFFSET + index * SECTOR_SIZE as u64, SECTOR_SIZE)?;
            if descriptor.at(1, 5)? != b"CD001" || descriptor[0] == 255 {
                break;
            }
            if descriptor[0] == 1 && primary.is_none() {
                primary = Some(descriptor);
            } else if descriptor[0] == 2 && joliet.is_none() && matches!(descriptor.at(88, 3)?, b"%/@" | b"%/C" | b"%/E") {
                joliet = Some(descriptor);
            }
        }
        let is_joliet = joliet.is_some();
        let descriptor = joliet.or(primary).ok_or_else(|| invalid("missing volume descriptor"))?;
        if descriptor.u16(128)? as usize != SECTOR_SIZE {
            return Err(invalid("unsupported block size"));
        }
        let mut file_system = IsoFileSystem { volume, files: Vec::new(), directories: FxHashMap::default() };
        file_system.add_file(descriptor.at(156, 34)?, String::new())?;
        // Files are numbered like The Sleuth Kit: by directory, in the order of the path table.
        let table_size = descriptor.u32(132)? as u64;
        if table_size > file_system.volume.size {
            return Err(invalid("invalid path table"));
        }
        let table = file_system.volume.read(descriptor.u32(140)? as u64 * SECTOR_SIZE as u64, table_size as usize)?;
        let mut offset = 0;
        while let Ok(record) = table.at(offset, 8) {
            let directory = (record.u32(2)? as u64 + record[1] as u64) * SECTOR_SIZE as u64;
            offset += (8 + record[0] as usize).next_multiple_of(2);
            // The other directories are still processed when one is corrupted.
            if let Err(error) = file_system.read_directory(directory, is_joliet) {
                eprintln!("unable to read directory at offset {}: {}", directory, error);
            }
        }
        Ok(root_directory(Arc::new(file_system)))
    }

    fn add_file(&mut self, record: &[u8], path_name: String) -> io::Result<()> {
        const DIRECTORY: u8 = 2;
        let extent = extent(record)?;
        self.files.push(File {
            path_name,
            extents: vec![extent],
            size: extent.1,
            is_directory: record[25] & DIRECTORY != 0,
            creation_time: recording_time(record.at(18, 7)?),
        });
        Ok(())
    }

    fn read_directory(&mut self, directory: u64, is_joliet: bool) -> io::Result<()> {
        const MULTIPLE_EXTENTS: u8 = 0x80;
        // The first record is that of the directory itself.
        let size = self.volume.read(directory, SECTOR_SIZE)?.u32(10)? as u64;
        if self.directories.contains_key(&directory) || size > self.volume.size {
            return Err(invalid("invalid directory"));
        }
        let data = self.volume.read(directory, size as usize)?;
        let mut numbers = Vec::new();
        let mut is_continued = false;
        for sector in data.chunks(SECTOR_SIZE) {
            let mut offset = 0;
            while let Ok(size) = sector.byte(offset) {
                let Ok(record) = sector.at(offset, size as usize) else { break };
                if size < 34 {
                    break;
                }
                offset += size as usize;
                let name = record.at(33, record[32] as usize)?;
                if matches!(name, b"\0" | b"\x01") {
                    continue;
                }
                // Files of 4 GiB and more have a record for every extent.
                let is_continuation = std::mem::replace(&mut is_continued, record[25] & MULTIPLE_EXTENTS != 0);
                if let Some(file) = self.files.last_mut().filter(|_| is_continuation) {
                    let (_, size, location) = extent(record)?;
                    file.extents.push((file.size, size, location));
                    file.size += size;
                    continue;
                }
                let name = match is_joliet {
                    true => without_version(&utf16be(name)),
                    false => {
                        let system_use = record.tail((33 + name.len()).next_multiple_of(2));
                        let alternate_name = self.alternate_name(system_use);
                        alternate_name.unwrap_or_else(|| without_version(&String::from_utf8_lossy(name)))
                    }
                };
                numbers.push(self.files.len() as u64);
                self.add_file(record, name)?;
            }
        }
        self.directories.insert(directory, numbers);
        Ok(())
    }

    /// Returns the Rock Ridge name of a file.
    fn alternate_name(&self, system_use: &[u8]) -> Option<String> {
        const MAXIMUM_CONTINUATIONS: usize = 32;
        let mut name = Vec::new();
        let mut data = system_use.to_vec();
        for _ in 0..MAXIMUM_CONTINUATIONS {
            let mut continuation = None;
            let mut offset = 0;
            while let Ok(size) = data.byte(offset + 2) {
                let Ok(entry) = data.at(offset, size as usize) else { break };
                if size < 4 {
                    break;
                }
                match &entry[..2] {
                    b"NM" => name.extend_from_slice(entry.tail(5)),
                    b"CE" => {
                        let location = entry.u32(4).ok()? as u64 * SECTOR_SIZE as u64 + entry.u32(12).ok()? as u64;
                        let size = entry.u32(20).ok()? as usize;
                        continuation = self.volume.read(location, size.min(SECTOR_SIZE)).ok();
                    }
                    _ => {}
                }
                offset += size as usize;
            }
            match continuation {
                Some(next) => data = next,
                None => break,
            }
        }
        (!name.is_empty()).then(|| String::from_utf8_lossy(&name).into_owned())
    }

    fn file(&self, entry: &Entry) -> io::Result<&File> {
        let file = entry.inode.and_then(|number| self.files.get(number as usize));
        file.ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

/// Removes the version and the separator of an empty extension from a name.
fn without_version(name: &str) -> String {
    let name = name.split(';').next().unwrap_or("");
    name.strip_suffix('.').unwrap_or(name).to_owned()
}

fn root_directory(file_system: Arc<IsoFileSystem>) -> Entry {
    let mut entry = Entry::new(file_system, "/".to_owned(), Kind::Directory);
    entry.inode = Some(ROOT_DIRECTORY);
    entry
}

impl FileSystem for IsoFileSystem {
    fn type_indicator(&self) -> &'static str {
        "TSK"
    }

    fn type_name(&self) -> String {
        "ISO9660".to_owned()
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.volume.path_spec)
    }

    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        let numbers = self.directories.get(&self.file(directory)?.extents[0].2).map_or(&[][..], |numbers| numbers);
        let entry = |number: &u64| {
            let file = &self.files[*number as usize];
            let path = format!("{}/{}", directory.path.trim_end_matches('/'), file.path_name);
            let mut entry = Entry::new(self.clone(), path, if file.is_directory { Kind::Directory } else { Kind::File });
            entry.size = Some(file.size);
            entry.inode = Some(*number);
            // The Sleuth Kit has no owner and permissions either.
            entry.mode = Some(0);
            entry.owner = Some(0);
            entry.group = Some(0);
            entry.links = Some(1);
            entry.times.creation = file.creation_time.clone();
            entry
        };
        Ok(numbers.iter().map(entry).collect())
    }

    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        let mut entry = root_directory(self);
        for name in path.split('/').filter(|name| !name.is_empty()) {
            entry = entry.list().ok()?.into_iter().find(|child| child.name() == name)?;
        }
        Some(entry)
    }

    fn read(&self, entry: &Entry) -> io::Result<Data> {
        let file = self.file(entry)?;
        self.volume.read_parts(&file.extents, file.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_recording_time() {
        // 2021-07-22 16:07:31 with offsets of UTC and UTC+2.
        let time = |offset| recording_time(&[121, 7, 22, 16, 7, 31, offset]).unwrap().micros();
        assert_eq!(time(0), Some(1_626_970_051_000_000));
        assert_eq!(time(8), Some(1_626_962_851_000_000));
        assert!(recording_time(&[0; 7]).is_none());
    }

    #[test]
    fn removes_versions() {
        assert_eq!(without_version("README.TXT;1"), "README.TXT");
        assert_eq!(without_version("README.;1"), "README");
        assert_eq!(without_version(".profile"), ".profile");
    }
}
