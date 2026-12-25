//! ZIP and TAR archives.

use std::collections::{HashMap, HashSet};
use std::io::{self, Cursor, Read};
use std::sync::Arc;

use crate::compression::read_data;
use crate::datetime::Dt;
use crate::engine::path_spec;
use crate::vfs::{Data, Entry, FileSystem, Kind, Times};

type Zip = zip::ZipArchive<Cursor<SharedData>>;

#[derive(Clone)]
struct SharedData(Arc<Data>);

impl AsRef<[u8]> for SharedData {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

enum Content {
    None,
    /// Offset and size of data that is stored as is.
    Range(usize, usize),
    /// Data that is stored in parts.
    Sparse(Arc<Vec<u8>>),
    /// Index of a file in a ZIP archive.
    Zip(usize),
}

struct Member {
    kind: Kind,
    size: u64,
    mode: Option<u32>,
    owner: Option<u32>,
    group: Option<u32>,
    modification: Option<Dt>,
    link: Option<String>,
    content: Content,
}

pub struct ArchiveFileSystem {
    type_indicator: &'static str,
    parent: String,
    container: Entry,
    data: Arc<Data>,
    zip: Option<Zip>,
    /// Files and directories by path; those of a directory do not end with a separator.
    members: HashMap<String, Member>,
    directories: HashSet<String>,
    children: HashMap<String, Vec<String>>,
}

/// Returns the type indicator of an archive.
pub fn archive_type(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"PK\x03\x04") {
        return Some("ZIP");
    }
    let is_tar = data.get(257..265).is_some_and(|data| data.starts_with(b"ustar\0") || data == b"ustar  \0");
    is_tar.then_some("TAR")
}

impl ArchiveFileSystem {
    /// Opens the root directory of an archive that is stored in a file.
    pub fn open(container: &Entry, data: Arc<Data>) -> io::Result<Entry> {
        let type_indicator = archive_type(&data).ok_or(io::ErrorKind::InvalidData)?;
        let mut archive = ArchiveFileSystem {
            type_indicator,
            parent: path_spec(container),
            container: container.clone(),
            data: data.clone(),
            zip: None,
            members: HashMap::new(),
            directories: HashSet::new(),
            children: HashMap::new(),
        };
        if type_indicator == "ZIP" {
            archive.read_zip(data)?;
        } else {
            archive.read_tar(&data)?;
        }
        Ok(Arc::new(archive).entry("/", None))
    }

    fn read_zip(&mut self, data: Arc<Data>) -> io::Result<()> {
        let mut archive = zip::ZipArchive::new(Cursor::new(SharedData(data)))?;
        for index in 0..archive.len() {
            let file = archive.by_index_raw(index)?;
            let is_directory = file.is_dir();
            let time = file.last_modified().and_then(|time| {
                let (hours, minutes, seconds) = (time.hour(), time.minute(), time.second());
                Dt::elements(time.year().into(), time.month().into(), time.day().into(), hours.into(), minutes.into(), seconds.into())
            });
            let member = Member {
                kind: if is_directory { Kind::Directory } else { Kind::File },
                size: file.size(),
                mode: file.unix_mode().map(|mode| mode & 0xfff),
                owner: None,
                group: None,
                modification: time,
                link: None,
                content: match file.compression() {
                    _ if is_directory => Content::None,
                    zip::CompressionMethod::Stored if !file.encrypted() => {
                        Content::Range(file.data_start() as usize, file.size() as usize)
                    }
                    _ => Content::Zip(index),
                },
            };
            let name = file.name().to_owned();
            drop(file);
            self.add(&name, member);
        }
        self.zip = Some(archive);
        Ok(())
    }

    fn read_tar(&mut self, data: &[u8]) -> io::Result<()> {
        let mut archive = tar::Archive::new(Cursor::new(data));
        for entry in archive.entries_with_seek()? {
            // The files that precede corrupted data are used.
            let Ok(mut entry) = entry else { break };
            let mut modification = Dt::posix(entry.header().mtime().unwrap_or(0));
            if let Ok(Some(extensions)) = entry.pax_extensions() {
                let time = extensions.flatten().find(|item| item.key() == Ok("mtime"));
                if let Some(time) = time.and_then(|item| item.value().ok()?.parse::<f64>().ok()) {
                    modification = match time.fract() == 0.0 {
                        true => Dt::posix(time as i64),
                        false => Dt::posix_ns((time * 1e9).round_ties_even() as i64),
                    };
                }
            }
            let entry_type = entry.header().entry_type();
            let kind = match entry_type {
                tar::EntryType::Directory => Kind::Directory,
                tar::EntryType::Link | tar::EntryType::Symlink => Kind::Link,
                tar::EntryType::Char | tar::EntryType::Block => Kind::Device,
                tar::EntryType::Fifo => Kind::Pipe,
                _ => Kind::File,
            };
            let content = match kind {
                Kind::File if entry_type.is_gnu_sparse() => {
                    let mut data = Vec::new();
                    entry.read_to_end(&mut data)?;
                    Content::Sparse(Arc::new(data))
                }
                Kind::File => Content::Range(entry.raw_file_position() as usize, entry.size() as usize),
                _ => Content::None,
            };
            let header = entry.header();
            let member = Member {
                kind,
                size: if kind == Kind::File { entry.size() } else { 0 },
                mode: header.mode().ok().map(|mode| mode & 0xfff),
                owner: header.uid().ok().map(|identifier| identifier as u32),
                group: header.gid().ok().map(|identifier| identifier as u32),
                modification: Some(modification),
                link: entry.link_name_bytes().map(|name| String::from_utf8_lossy(&name).into_owned()),
                content,
            };
            let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            self.add(&name, member);
        }
        Ok(())
    }

    fn add(&mut self, name: &str, member: Member) {
        let Some(path) = normalize_path(name) else { return };
        let mut parent = String::new();
        let names: Vec<&str> = path.split('/').skip(1).collect();
        for (index, name) in names.iter().enumerate() {
            let child = format!("{}/{}", parent, name);
            let is_directory = index + 1 < names.len() || member.kind == Kind::Directory;
            if !self.directories.contains(&child) {
                if !self.members.contains_key(&child) {
                    self.children.entry(parent).or_default().push(child.clone());
                }
                if is_directory {
                    self.directories.insert(child.clone());
                }
            }
            parent = child;
        }
        let is_file = |member: &Member| member.kind != Kind::Directory;
        if is_file(&member) || !self.members.get(&path).is_some_and(is_file) {
            self.members.insert(path, member);
        }
    }

    fn entry(self: Arc<Self>, path: &str, member: Option<&Member>) -> Entry {
        Entry {
            path: path.to_owned(),
            kind: member.map_or(Kind::Directory, |member| member.kind),
            size: member.map(|member| member.size),
            inode: None,
            mode: member.and_then(|member| member.mode),
            owner: member.and_then(|member| member.owner),
            group: member.and_then(|member| member.group),
            links: None,
            times: Times { modification: member.and_then(|member| member.modification.clone()), ..Default::default() },
            stream: None,
            fs: self,
        }
    }
}

/// Resolves the segments of a path; returns none for the root and paths outside of the archive.
fn normalize_path(path: &str) -> Option<String> {
    let mut names = Vec::new();
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." => drop(names.pop()?),
            _ => names.push(name),
        }
    }
    (!names.is_empty()).then(|| format!("/{}", names.join("/")))
}

impl FileSystem for ArchiveFileSystem {
    fn type_indicator(&self) -> &'static str {
        self.type_indicator
    }

    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.parent)
    }

    fn container(&self) -> Option<&Entry> {
        Some(&self.container)
    }

    fn list(self: Arc<Self>, directory: &str) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for path in self.children.get(directory.trim_end_matches('/')).into_iter().flatten() {
            let member = self.members.get(path);
            if let Some(file) = member.filter(|member| member.kind != Kind::Directory) {
                entries.push(self.clone().entry(path, Some(file)));
            }
            if self.directories.contains(path) {
                let path = if self.type_indicator == "ZIP" { format!("{}/", path) } else { path.clone() };
                entries.push(self.clone().entry(&path, member.filter(|member| member.kind == Kind::Directory)));
            }
        }
        Ok(entries)
    }

    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        let path = normalize_path(path)?;
        let member = self.members.get(&path);
        (member.is_some() || self.directories.contains(&path)).then(|| self.clone().entry(&path, member))
    }

    fn read(&self, entry: &Entry) -> io::Result<Data> {
        match self.members.get(&entry.path).map(|member| &member.content) {
            Some(Content::Range(offset, size)) if offset + size <= self.data.len() => {
                Ok(Data::Slice(self.data.clone(), *offset, *size))
            }
            Some(Content::Range(..)) => Err(io::ErrorKind::UnexpectedEof.into()),
            Some(Content::Sparse(data)) => Ok(Data::Shared(data.clone())),
            Some(Content::Zip(index)) => {
                let mut archive = self.zip.clone().ok_or(io::ErrorKind::NotFound)?;
                let file = archive.by_index(*index)?;
                read_data(file)
            }
            _ => Err(io::ErrorKind::NotFound.into()),
        }
    }

    fn link(&self, entry: &Entry) -> Option<String> {
        self.members.get(&entry.path)?.link.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize_path("./a//b/../c/").as_deref(), Some("/a/c"));
        assert_eq!(normalize_path("../a"), None);
        assert_eq!(normalize_path("./"), None);
    }
}
