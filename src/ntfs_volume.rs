//! NTFS file systems.

use std::io;
use std::sync::Arc;

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::bytes::Bytes;
use crate::compression::{build_data, lznt1, lzxpress_huffman};
use crate::datetime::Dt;
use crate::image::Volume;
use crate::ntfs::{self, symbolic_link_target, Attribute, DataRun, FileName, MftEntry, INDEX_MASK, ROOT_DIRECTORY};
use crate::vfs::{Data, Entry, FileSystem, Kind, Times};

/// Files with the structure of the file system itself.
const METADATA_FILES: [&str; 14] = [
    "\\$AttrDef",
    "\\$BadClus",
    "\\$Bitmap",
    "\\$Boot",
    "\\$Extend\\$ObjId",
    "\\$Extend\\$Quota",
    "\\$Extend\\$Reparse",
    "\\$Extend\\$RmMetadata\\$Repair",
    "\\$Extend\\$RmMetadata\\$TxfLog\\$Tops",
    "\\$LogFile",
    "\\$Secure",
    "\\$UpCase",
    "\\$Volume",
    "\\$MFTMirr",
];

/// Returns if an entry is a metadata file and the name of the parser for its contents.
pub fn metadata_file(entry: &Entry) -> Option<Option<&'static str>> {
    if entry.fs.type_indicator() != "NTFS" {
        return None;
    }
    match (entry.path.as_str(), entry.stream.as_deref()) {
        ("\\$MFT" | "\\$MFTMirr", None) => Some(Some("mft")),
        ("\\$Extend\\$UsnJrnl", Some("$J")) => Some(Some("usnjrnl")),
        ("\\$MFT" | "\\$Extend\\$UsnJrnl", _) => Some(None),
        (path, _) => METADATA_FILES.contains(&path).then_some(None),
    }
}

const WOF_STREAM: &str = "WofCompressedData";
const WOF_REPARSE_TAG: u32 = 0x8000_0017;

/// Entry of a directory.
struct Link {
    /// MFT entry of the file.
    index: u64,
    file_name: FileName,
}

pub struct NtfsFileSystem {
    volume: Volume,
    cluster_size: u64,
    entry_size: usize,
    mft: Data,
    /// Entries of the directories by file reference.
    links: FxHashMap<u64, Vec<Link>>,
}

/// A file with the MFT entries that hold its attributes.
struct File {
    entries: Vec<MftEntry>,
}

/// Contents of an attribute, which can be stored in several parts.
struct Stream<'a> {
    name: &'a str,
    parts: Vec<&'a Attribute<'a>>,
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

impl File {
    fn attributes(&self) -> io::Result<Vec<Attribute<'_>>> {
        let mut attributes = Vec::new();
        for entry in &self.entries {
            attributes.extend(entry.attributes().map_err(invalid)?);
        }
        Ok(attributes)
    }
}

/// Returns the streams with data, the default stream has an empty name.
fn streams<'a>(attributes: &'a [Attribute<'a>]) -> Vec<Stream<'a>> {
    let mut streams: Vec<Stream> = Vec::new();
    for attribute in attributes.iter().filter(|attribute| attribute.kind == ntfs::DATA) {
        match streams.iter_mut().find(|stream| stream.name == attribute.name) {
            Some(stream) => stream.parts.push(attribute),
            None => streams.push(Stream { name: &attribute.name, parts: vec![attribute] }),
        }
    }
    for stream in &mut streams {
        stream.parts.sort_by_key(|part| part.non_resident.as_ref().map_or(0, |data| data.first_cluster));
    }
    streams
}

impl Stream<'_> {
    fn size(&self) -> u64 {
        self.parts[0].non_resident.as_ref().map_or(self.parts[0].data.len() as u64, |data| data.size)
    }
}

impl NtfsFileSystem {
    pub fn is_supported(boot_sector: &[u8]) -> bool {
        boot_sector.at(3, 8).is_ok_and(|signature| signature == b"NTFS    ")
    }

    /// Opens the file system and returns its root directory.
    pub fn open(volume: Volume) -> io::Result<Entry> {
        let boot_sector = volume.read(0, 512)?;
        let bytes_per_sector = boot_sector.u16(11)? as u64;
        let sectors_per_cluster = match boot_sector[13] {
            value @ 0..=128 => value as u64,
            value => 1 << (256 - value as u64).min(16),
        };
        let cluster_size = bytes_per_sector * sectors_per_cluster;
        let entry_size = match boot_sector[64] as i8 {
            value @ ..=-1 => 1 << value.unsigned_abs().min(31),
            value => value as u64 * cluster_size,
        };
        if cluster_size == 0 || !(512..=65536).contains(&entry_size) {
            return Err(invalid("unsupported NTFS boot sector"));
        }
        let mut file_system =
            NtfsFileSystem { volume, cluster_size, entry_size: entry_size as usize, mft: Data::Owned(Vec::new()), links: FxHashMap::default() };
        // The first entry describes the location of the MFT itself.
        let mft_offset = boot_sector.u64(48)?.checked_mul(cluster_size).ok_or_else(|| invalid("invalid MFT offset"))?;
        let first = file_system.volume.read(mft_offset, entry_size as usize)?;
        let entry = MftEntry::read(&first, 0).map_err(invalid)?.ok_or_else(|| invalid("missing MFT"))?;
        let file = File { entries: vec![entry] };
        file_system.mft = file_system.read_stream(&find_stream(&file.attributes()?, "")?)?;
        // An MFT with many fragments needs additional entries, which are part of the first fragment.
        if let Some(file) = file_system.file(0)?.filter(|file| file.entries.len() > 1) {
            file_system.mft = file_system.read_stream(&find_stream(&file.attributes()?, "")?)?;
        }
        file_system.read_links();
        let root = file_system.file(ROOT_DIRECTORY)?.ok_or_else(|| invalid("missing root directory"))?;
        let mut entry = Entry::new(Arc::new(file_system), "\\".to_owned(), Kind::Directory);
        entry.inode = Some(root.entries[0].file_reference);
        Ok(entry)
    }

    fn mft_entry(&self, index: u64) -> Option<MftEntry> {
        let offset = usize::try_from(index).ok()?.checked_mul(self.entry_size)?;
        MftEntry::read(self.mft.at(offset, self.entry_size).ok()?, index).ok()?
    }

    /// Determines the entries of every directory from the names of the files.
    fn read_links(&mut self) {
        let count = (self.mft.len() / self.entry_size) as u64;
        let references: Vec<Option<u64>> = (0..count)
            .into_par_iter()
            .map(|index| self.mft_entry(index).filter(|entry| entry.is_allocated).map(|entry| entry.file_reference))
            .collect();
        let is_valid = |reference: u64| {
            references.get((reference & INDEX_MASK) as usize).is_some_and(|current| *current == Some(reference))
        };
        let links: Vec<Link> = (0..count)
            .into_par_iter()
            .flat_map_iter(|index| {
                let entry = self.mft_entry(index).filter(|entry| entry.is_allocated);
                let entry = entry.filter(|entry| entry.base_reference == 0 || is_valid(entry.base_reference));
                let index = entry.as_ref().map_or(0, |entry| match entry.base_reference & INDEX_MASK {
                    0 => entry.file_reference & INDEX_MASK,
                    base => base,
                });
                let attributes = entry.as_ref().and_then(|entry| entry.attributes().ok()).unwrap_or_default();
                let names = attributes.iter().filter(|attribute| attribute.kind == ntfs::FILE_NAME);
                let links = names.filter_map(|attribute| {
                    let file_name = FileName::read(attribute.data).ok()?;
                    let is_link = file_name.namespace != ntfs::NAMESPACE_DOS && index != ROOT_DIRECTORY;
                    (is_link && is_valid(file_name.parent_reference)).then_some(Link { index, file_name })
                });
                links.collect::<Vec<_>>()
            })
            .collect();
        for link in links {
            self.links.entry(link.file_name.parent_reference).or_default().push(link);
        }
    }

    fn file(&self, index: u64) -> io::Result<Option<File>> {
        let Some(base) = self.mft_entry(index) else { return Ok(None) };
        let attributes = base.attributes().map_err(invalid)?;
        let list = attributes.iter().find(|attribute| attribute.kind == ntfs::ATTRIBUTE_LIST);
        let mut references = Vec::new();
        if let Some(list) = list {
            let data = match &list.non_resident {
                Some(_) => self.read_stream(&Stream { name: "", parts: vec![list] })?,
                None => Data::Owned(list.data.to_vec()),
            };
            let mut offset = 0;
            while let Ok(size) = data.u16(offset + 4) {
                if size == 0 {
                    break;
                }
                references.push(data.u64(offset + 16)?);
                offset += size as usize;
            }
        }
        drop(attributes);
        references.sort_unstable();
        references.dedup();
        let mut entries = vec![base];
        for reference in references.into_iter().filter(|reference| reference & INDEX_MASK != index) {
            entries.extend(self.mft_entry(reference & INDEX_MASK).filter(|entry| entry.file_reference == reference));
        }
        Ok(Some(File { entries }))
    }

    fn read_stream(&self, stream: &Stream) -> io::Result<Data> {
        let Some(first) = &stream.parts[0].non_resident else {
            return Ok(Data::Owned(stream.parts[0].data.to_vec()));
        };
        let mut runs: Vec<DataRun> = Vec::new();
        for part in stream.parts.iter().filter_map(|part| part.non_resident.as_ref()) {
            runs.extend(part.data_runs().map_err(invalid)?);
        }
        if let [DataRun { first_cluster: 0, count, location: Some(location) }] = runs.as_slice() {
            let is_complete = first.valid_size >= first.size && count.saturating_mul(self.cluster_size) >= first.size;
            if is_complete && !first.is_compressed {
                if let Some(data) = self.volume.slice(location * self.cluster_size, first.size as usize) {
                    return Ok(data);
                }
            }
        }
        build_data(first.size, |data| {
            if first.is_compressed {
                return self.read_compressed(&runs, first.compression_unit, data);
            }
            let valid_size = first.valid_size.min(first.size) as usize;
            self.read_runs(&runs, 0, &mut data[..valid_size])
        })
    }

    /// Reads a change journal without its start, which is sparse and can be very large.
    fn read_change_journal(&self, stream: &Stream) -> io::Result<Data> {
        const BLOCK_SIZE: u64 = 4096;
        let mut runs = Vec::new();
        for part in stream.parts.iter().filter_map(|part| part.non_resident.as_ref()) {
            runs.extend(part.data_runs().map_err(invalid)?);
        }
        let first = runs.iter().find(|run| run.location.is_some()).map_or(0, |run| run.first_cluster);
        let start = (first * self.cluster_size / BLOCK_SIZE * BLOCK_SIZE).min(stream.size());
        if start == 0 || start % self.cluster_size != 0 {
            return self.read_stream(stream);
        }
        build_data(stream.size() - start, |data| self.read_runs(&runs, start / self.cluster_size, data))
    }

    /// Reads the clusters from the first cluster on, those that are sparse are left as is.
    fn read_runs(&self, runs: &[DataRun], first_cluster: u64, data: &mut [u8]) -> io::Result<()> {
        const PART_SIZE: usize = 4 << 20;
        let start = first_cluster * self.cluster_size;
        let end = start + data.len() as u64;
        for run in runs {
            let Some(location) = run.location else { continue };
            let run_start = run.first_cluster.saturating_mul(self.cluster_size);
            let run_end = run_start.saturating_add(run.count.saturating_mul(self.cluster_size)).min(end);
            if run_end <= start || run_start >= end {
                continue;
            }
            let part_start = run_start.max(start);
            let offset = location.checked_mul(self.cluster_size).ok_or_else(|| invalid("invalid data run"))? + part_start - run_start;
            let part = &mut data[(part_start - start) as usize..(run_end - start) as usize];
            part.par_chunks_mut(PART_SIZE).enumerate().try_for_each(|(index, part)| {
                self.volume.read_at(offset + (index * PART_SIZE) as u64, part)
            })?;
        }
        Ok(())
    }

    fn read_compressed(&self, runs: &[DataRun], compression_unit: u64, data: &mut [u8]) -> io::Result<()> {
        let unit_size = (compression_unit * self.cluster_size) as usize;
        data.par_chunks_mut(unit_size).enumerate().try_for_each(|(index, data)| {
            let first_cluster = index as u64 * compression_unit;
            let end = first_cluster + compression_unit;
            let clusters = runs.iter().filter(|run| run.location.is_some()).map(|run| {
                (run.first_cluster + run.count).min(end).saturating_sub(run.first_cluster.max(first_cluster))
            });
            match clusters.sum::<u64>() {
                0 => Ok(()),
                count if count == compression_unit => self.read_runs(runs, first_cluster, data),
                count => {
                    let mut compressed = vec![0; (count * self.cluster_size) as usize];
                    self.read_runs(runs, first_cluster, &mut compressed)?;
                    lznt1(&compressed, data).map(drop)
                }
            }
        })
    }

    /// Reads a file that is compressed by the Windows Overlay Filter.
    fn read_wof(&self, attributes: &[Attribute], size: u64) -> io::Result<Data> {
        let reparse_point = attributes.iter().find(|attribute| attribute.kind == ntfs::REPARSE_POINT);
        let chunk_size = match reparse_point.and_then(|attribute| attribute.data.u32(20).ok()) {
            Some(0) => 4096,
            Some(2) => 8192,
            Some(3) => 16384,
            _ => return Err(invalid("unsupported compression of the Windows Overlay Filter")),
        };
        let compressed = self.read_stream(&find_stream(attributes, WOF_STREAM)?)?;
        let count = size.div_ceil(chunk_size) as usize;
        let table_size = count.saturating_sub(1) * 4;
        let offset = |index: usize| -> io::Result<usize> {
            Ok(match index {
                0 => table_size,
                _ if index == count => compressed.len(),
                _ => table_size + compressed.u32((index - 1) * 4)? as usize,
            })
        };
        build_data(size, |data| {
            data.par_chunks_mut(chunk_size as usize).enumerate().try_for_each(|(index, data)| {
                let (start, end) = (offset(index)?, offset(index + 1)?);
                let chunk = compressed.get(start..end).ok_or_else(|| invalid("invalid chunk"))?;
                match chunk.len() == data.len() {
                    true => data.copy_from_slice(chunk),
                    false => {
                        let chunk = lzxpress_huffman(chunk, data.len()).ok_or_else(|| invalid("invalid compressed data"))?;
                        data.copy_from_slice(&chunk);
                    }
                }
                Ok(())
            })
        })
    }

    /// Returns the entries for a file and its alternate data streams.
    fn entries(self: &Arc<Self>, directory: &Entry, link: &Link) -> io::Result<Vec<Entry>> {
        let Some(file) = self.file(link.index)? else { return Ok(Vec::new()) };
        let attributes = file.attributes()?;
        let find = |kind| attributes.iter().find(|attribute| attribute.kind == kind);
        let reparse_point = find(ntfs::REPARSE_POINT);
        let is_wof = reparse_point.is_some_and(|attribute| attribute.data.u32(0) == Ok(WOF_REPARSE_TAG));
        let information = find(ntfs::STANDARD_INFORMATION).map_or(&[][..], |attribute| attribute.data);
        let is_directory = attributes.iter().any(|attribute| attribute.kind == ntfs::INDEX_ROOT && attribute.name == "$I30");
        let kind = if reparse_point.and_then(|attribute| symbolic_link_target(attribute.data)).is_some() {
            Kind::Link
        } else if is_directory {
            Kind::Directory
        } else if information.u32(32).is_ok_and(|flags| flags & 0x40 != 0) {
            Kind::Device
        } else {
            Kind::File
        };
        let path = format!("{}\\{}", directory.path.trim_end_matches('\\'), link.file_name.name);
        let mut entry = Entry::new(self.clone(), path, kind);
        let streams = streams(&attributes);
        let time = |offset| information.u64(offset).ok().map(Dt::filetime);
        entry.size = Some(streams.iter().find(|stream| stream.name.is_empty()).map_or(0, Stream::size));
        entry.inode = Some(file.entries[0].file_reference);
        entry.name_attribute = attributes.iter().position(|attribute| {
            attribute.kind == ntfs::FILE_NAME
                && FileName::read(attribute.data).is_ok_and(|name| {
                    name.parent_reference == link.file_name.parent_reference && name.name == link.file_name.name
                })
        });
        entry.times = Times {
            creation: time(0),
            modification: time(8),
            change: time(16),
            access: time(24),
            deletion: None,
            ..Times::default()
        };
        let mut entries = vec![entry.clone()];
        for stream in streams.iter().filter(|stream| !stream.name.is_empty() && !(is_wof && stream.name == WOF_STREAM)) {
            entries.push(Entry { kind: Kind::File, size: Some(stream.size()), stream: Some(stream.name.to_owned()), ..entry.clone() });
        }
        Ok(entries)
    }
}

fn find_stream<'a>(attributes: &'a [Attribute<'a>], name: &str) -> io::Result<Stream<'a>> {
    streams(attributes).into_iter().find(|stream| stream.name == name).ok_or_else(|| io::ErrorKind::NotFound.into())
}

impl FileSystem for NtfsFileSystem {
    fn type_indicator(&self) -> &'static str {
        "NTFS"
    }

    fn separator(&self) -> char {
        '\\'
    }

    fn display_prefix(&self) -> String {
        if self.volume.is_snapshot() { format!("{}:", self.volume.name.to_uppercase()) } else { String::new() }
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.volume.path_spec)
    }

    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for link in directory.inode.and_then(|reference| self.links.get(&reference)).into_iter().flatten() {
            // The other files are still processed when one is corrupted.
            match self.entries(directory, link) {
                Ok(items) => entries.extend(items),
                Err(error) => eprintln!("unable to read {}\\{}: {}", directory.path, link.file_name.name, error),
            }
        }
        Ok(entries)
    }

    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        let mut entry = Entry::new(self.clone(), "\\".to_owned(), Kind::Directory);
        entry.inode = Some(self.mft_entry(ROOT_DIRECTORY)?.file_reference);
        for name in path.split('\\').filter(|name| !name.is_empty()) {
            let is_match = |link: &&Link| link.file_name.name.to_lowercase() == name.to_lowercase();
            let link = self.links.get(&entry.inode?)?.iter().find(is_match)?;
            entry = self.entries(&entry, link).ok()?.into_iter().next()?;
        }
        Some(entry)
    }

    fn read(&self, entry: &Entry) -> io::Result<Data> {
        let index = entry.inode.ok_or(io::ErrorKind::NotFound)? & INDEX_MASK;
        let file = self.file(index)?.ok_or(io::ErrorKind::NotFound)?;
        let attributes = file.attributes()?;
        let stream = match find_stream(&attributes, entry.stream.as_deref().unwrap_or("")) {
            Ok(stream) => stream,
            Err(_) if entry.stream.is_none() => return Ok(Data::Owned(Vec::new())),
            Err(error) => return Err(error),
        };
        let reparse_point = attributes.iter().find(|attribute| attribute.kind == ntfs::REPARSE_POINT);
        if entry.stream.is_none() && reparse_point.is_some_and(|attribute| attribute.data.u32(0) == Ok(WOF_REPARSE_TAG)) {
            return self.read_wof(&attributes, stream.size());
        }
        if metadata_file(entry) == Some(Some("usnjrnl")) {
            return self.read_change_journal(&stream);
        }
        self.read_stream(&stream)
    }
}
