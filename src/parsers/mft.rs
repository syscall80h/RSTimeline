//! NTFS $MFT metadata files and USN change journals.

use super::distributed_link_tracking;
use crate::bytes::{utf16, Bytes};
use crate::datetime::Dt;
use crate::engine::{display_name, location, Ctx, Error, Result};
use crate::ntfs::{self, Attribute, FileName, MftEntry, INDEX_MASK, ROOT_DIRECTORY};
use crate::value::EventData;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::sync::OnceLock;

const NAME: &str = "mft";
const MAXIMUM_DEPTH: usize = 256;

/// What is needed of an entry to determine the paths of its children.
struct Node {
    file_reference: u64,
    base_reference: u64,
    is_allocated: bool,
    /// Parent reference and name of the first name that is not a DOS name.
    name: Option<(u64, String)>,
    path: OnceLock<Option<String>>,
}

struct Mft<'a> {
    data: &'a [u8],
    entry_size: usize,
    nodes: Vec<Option<Node>>,
    /// Entries that hold additional attributes, by the file reference of the base entry.
    extensions: FxHashMap<u64, Vec<u64>>,
}

fn time(filetime: u64) -> Option<Dt> {
    (filetime != 0).then(|| Dt::filetime(filetime))
}

impl Mft<'_> {
    fn entry(&self, index: u64) -> std::result::Result<Option<MftEntry>, String> {
        let offset = index as usize * self.entry_size;
        MftEntry::read(self.data.at(offset, self.entry_size)?, index)
    }

    fn node(&self, index: u64) -> Option<Node> {
        let entry = self.entry(index).ok()??;
        let name = |entry: &MftEntry| {
            let attributes = entry.attributes().ok()?;
            let mut names = attributes.iter().filter(|a| a.kind == ntfs::FILE_NAME);
            names.find_map(|a| {
                let name = FileName::read(a.data).ok()?;
                (name.namespace != ntfs::NAMESPACE_DOS).then_some((name.parent_reference, name.name))
            })
        };
        Some(Node {
            file_reference: entry.file_reference,
            base_reference: entry.base_reference,
            is_allocated: entry.is_allocated,
            name: name(&entry),
            path: OnceLock::new(),
        })
    }

    /// Determines the path of a name in the directory with the given reference.
    fn path(&self, index: u64, parent: u64, name: &str, depth: usize) -> String {
        let parent_index = parent & INDEX_MASK;
        if index == ROOT_DIRECTORY {
            return "\\".to_owned() + name.get(1..).unwrap_or("");
        }
        if parent_index == ROOT_DIRECTORY {
            return format!("\\{}", name);
        }
        if parent_index == 0 || parent_index == index {
            return name.to_owned();
        }
        format!("{}\\{}", self.directory(parent, depth + 1).unwrap_or("$Orphan"), name)
    }

    fn directory(&self, reference: u64, depth: usize) -> Option<&str> {
        let index = reference & INDEX_MASK;
        let node = self.nodes.get(index as usize)?.as_ref()?;
        let sequence = |reference: u64| (reference >> 48) as u16;
        let is_deleted = !node.is_allocated && sequence(reference) == sequence(node.file_reference).wrapping_sub(1);
        if node.file_reference != reference && !is_deleted || depth > MAXIMUM_DEPTH {
            return None;
        }
        let path = || {
            let extension = || {
                let extensions = self.extensions.get(&node.file_reference)?;
                extensions.iter().find_map(|i| self.nodes[*i as usize].as_ref()?.name.as_ref())
            };
            let (parent, name) = node.name.as_ref().or_else(extension)?;
            Some(self.path(index, *parent, name, depth))
        };
        node.path.get_or_init(path).as_deref()
    }

    fn parse_entry(&self, ctx: &Ctx, index: u64) -> std::result::Result<(), String> {
        let Some(entry) = self.entry(index)? else { return Ok(()) };
        if entry.base_reference != 0 {
            return Ok(());
        }
        let mut attributes = entry.attributes()?;
        let mut extensions = Vec::new();
        if attributes.iter().any(|a| a.kind == ntfs::ATTRIBUTE_LIST) {
            for index in self.extensions.get(&entry.file_reference).into_iter().flatten() {
                extensions.extend(self.entry(*index)?);
            }
        }
        for extension in &extensions {
            attributes.extend(extension.attributes()?);
        }
        let find = |kind| attributes.iter().find(|a: &&Attribute| a.kind == kind);
        let target = find(ntfs::REPARSE_POINT).and_then(|a| ntfs::symbolic_link_target(a.data));
        let event = |kind: u32, path_hints: Vec<String>| {
            EventData::new("fs:stat:ntfs")
                .with("attribute_type", kind)
                .with("display_name", display_name(ctx.entry))
                .with("file_reference", entry.file_reference)
                .with("file_system_type", "NTFS")
                .with("filename", location(ctx.entry))
                .with("is_allocated", entry.is_allocated)
                .with("path_hints", Some(path_hints).filter(|p| !p.is_empty()))
                .with("symbolic_link_target", target.as_deref())
        };
        let mut path_hints = Vec::new();
        let mut standard_information = None;
        let mut data_streams = Vec::new();
        for attribute in &attributes {
            let result = match attribute.kind {
                ntfs::STANDARD_INFORMATION => {
                    standard_information = Some(attribute.data);
                    Ok(())
                }
                ntfs::FILE_NAME => FileName::read(attribute.data).map(|name| {
                    let path = self.path(index, name.parent_reference, &name.name, 0);
                    if name.namespace != ntfs::NAMESPACE_DOS {
                        path_hints.push(path.clone());
                    }
                    ctx.emit(
                        NAME,
                        event(attribute.kind, vec![path])
                            .with("file_attribute_flags", name.flags)
                            .with("name", name.name)
                            .with("parent_file_reference", name.parent_reference)
                            .with("access_time", time(name.access_time))
                            .with("creation_time", time(name.creation_time))
                            .with("entry_modification_time", time(name.entry_modification_time))
                            .with("modification_time", time(name.modification_time)),
                    );
                }),
                ntfs::OBJECT_ID => {
                    let origin = format!("$MFT: {}-{}", index, entry.file_reference >> 48);
                    for offset in [0, 32] {
                        if let Ok(identifier) = attribute.data.at(offset, 16) {
                            distributed_link_tracking(ctx, NAME, identifier, &origin);
                        }
                    }
                    Ok(())
                }
                ntfs::DATA => {
                    data_streams.push(attribute.name.as_str());
                    Ok(())
                }
                _ => Ok(()),
            };
            if let Err(e) = result {
                ctx.warn(NAME, format!("unable to parse attribute of MFT entry: {} with error: {}", index, e));
            }
        }
        let Some(d) = standard_information else { return Ok(()) };
        let mut paths = Vec::new();
        for path in &path_hints {
            let path = if path.is_empty() { "\\" } else { path };
            if data_streams.is_empty() {
                paths.push(path.to_owned());
            }
            for stream in &data_streams {
                paths.push(if stream.is_empty() { path.to_owned() } else { format!("{}:{}", path, stream) });
            }
        }
        ctx.emit(
            NAME,
            event(ntfs::STANDARD_INFORMATION, paths)
                .with("access_time", time(d.u64(24)?))
                .with("creation_time", time(d.u64(0)?))
                .with("entry_modification_time", time(d.u64(16)?))
                .with("modification_time", time(d.u64(8)?)),
        );
        Ok(())
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    let entry_size = match ctx.data.u32(28)? {
        4096 => 4096,
        _ => 1024,
    };
    let count = (ctx.data.len() / entry_size) as u64;
    let mut mft = Mft { data: ctx.data, entry_size, nodes: Vec::new(), extensions: FxHashMap::default() };
    mft.nodes = (0..count).into_par_iter().map(|index| mft.node(index)).collect();
    for node in mft.nodes.iter().flatten().filter(|n| n.base_reference != 0) {
        mft.extensions.entry(node.base_reference).or_default().push(node.file_reference & INDEX_MASK);
    }
    (0..count).into_par_iter().for_each(|index| {
        if let Err(e) = mft.parse_entry(ctx, index) {
            ctx.warn(NAME, format!("unable to parse MFT entry: {} with error: {}", index, e));
        }
        ctx.app.progress.add_partial(entry_size as u64);
    });
    ctx.app.progress.remove_partial(count * entry_size as u64);
    Ok(())
}

/// Parses the $J data stream of a USN change journal.
///
/// Plaso only reads change journals from an NTFS volume. Triage collections
/// contain them as a file, hence this parser relies on the name of the file.
pub fn parse_usnjrnl(ctx: &Ctx) -> Result<()> {
    const NAME: &str = "usnjrnl";
    const BLOCK_SIZE: usize = 4096;

    let name = ctx.entry.stream.as_deref().unwrap_or(ctx.entry.name()).to_ascii_lowercase();
    if !name.ends_with("$j") && !name.contains("usnjrnl") {
        return Err(Error::WrongParser);
    }
    // The start of a journal in a file system is sparse and not part of the data.
    let base = ctx.entry.size.map_or(0, |size| size as usize - ctx.data.len());
    ctx.data.par_chunks(BLOCK_SIZE).enumerate().for_each(|(index, block)| {
        let mut offset = 0;
        while let Ok(size) = block.u32(offset) {
            let size = size as usize;
            if size == 0 {
                break;
            }
            // Plaso reports the offset of the end of the record.
            match usn_record(block.tail(offset), size, base + index * BLOCK_SIZE + offset + size) {
                Ok(event) => ctx.emit(NAME, event),
                Err(e) => {
                    ctx.warn(NAME, format!("unable to parse record at offset: {} with error: {}", base + index * BLOCK_SIZE + offset, e));
                    break;
                }
            }
            offset += size;
        }
    });
    Ok(())
}

fn usn_record(data: &[u8], size: usize, offset: usize) -> std::result::Result<EventData, String> {
    let d = data.at(0, size)?;
    // File references are 128 bits in version 3.
    let extra = match d.u16(4)? {
        2 => 0,
        3 => 8,
        version => return Err(format!("unsupported record version: {}", version)),
    };
    let rest = d.tail(extra * 2);
    let name = d.at(rest.u16(58)? as usize, rest.u16(56)? as usize)?;
    Ok(EventData::new("fs:ntfs:usn_change")
        .with("file_attribute_flags", rest.u32(52)?)
        .with("file_reference", d.u64(8)?)
        .with("filename", utf16(name))
        .with("offset", offset)
        .with("parent_file_reference", d.u64(16 + extra)?)
        .with("update_reason_flags", rest.u32(40)?)
        .with("update_sequence_number", rest.u64(24)?)
        .with("update_source_flags", rest.u32(44)?)
        .with("update_time", time(rest.u64(32)?)))
}
