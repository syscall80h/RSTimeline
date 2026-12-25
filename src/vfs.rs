//! Access to files, independent of where they are stored.

use crate::compression::Decompressed;
use crate::datetime::Dt;
use crate::engine::path_spec;
use std::io;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;

/// The contents of a file.
pub enum Data {
    Mapped(memmap2::Mmap),
    Owned(Vec<u8>),
    Shared(Arc<Vec<u8>>),
    /// Offset and size of a part of other data.
    Slice(Arc<Data>, usize, usize),
}

impl Deref for Data {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Data::Mapped(m) => m,
            Data::Owned(v) => v,
            Data::Shared(v) => v,
            Data::Slice(data, offset, size) => &data[*offset..*offset + *size],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Link,
    BlockDevice,
    CharacterDevice,
    Device,
    Pipe,
    Socket,
}

impl Kind {
    /// Name used by dfVFS.
    pub fn name(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Directory => "directory",
            Kind::Link => "link",
            Kind::BlockDevice => "block_device",
            Kind::CharacterDevice => "character_device",
            Kind::Device => "device",
            Kind::Pipe => "pipe",
            Kind::Socket => "socket",
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct Times {
    pub access: Option<Dt>,
    pub added: Option<Dt>,
    pub backup: Option<Dt>,
    pub change: Option<Dt>,
    pub creation: Option<Dt>,
    pub modification: Option<Dt>,
    pub deletion: Option<Dt>,
}

/// A file, directory or other entry of a file system.
#[derive(Clone)]
pub struct Entry {
    pub fs: Arc<dyn FileSystem>,
    /// Full path within the file system.
    pub path: String,
    pub kind: Kind,
    pub size: Option<u64>,
    pub inode: Option<u64>,
    pub mode: Option<u32>,
    pub owner: Option<u32>,
    pub group: Option<u32>,
    pub links: Option<u32>,
    pub times: Times,
    /// Name of an alternate data stream.
    pub stream: Option<String>,
    /// Index of the attribute with the name of an NTFS file.
    pub name_attribute: Option<usize>,
    /// Names of the extended attributes.
    pub attribute_names: Vec<String>,
}

impl Entry {
    /// Creates an entry without metadata.
    pub fn new(fs: Arc<dyn FileSystem>, path: String, kind: Kind) -> Entry {
        Entry {
            fs,
            path,
            kind,
            size: None,
            inode: None,
            mode: None,
            owner: None,
            group: None,
            links: None,
            times: Times::default(),
            stream: None,
            name_attribute: None,
            attribute_names: Vec::new(),
        }
    }

    /// Returns the entries of a directory.
    pub fn list(&self) -> io::Result<Vec<Entry>> {
        self.fs.clone().list(self)
    }

    pub fn name(&self) -> &str {
        self.path.trim_end_matches(self.fs.separator()).rsplit(self.fs.separator()).next().unwrap_or("")
    }

    pub fn parent(&self) -> &str {
        self.path.rsplit_once(self.fs.separator()).map_or("", |p| p.0)
    }

    pub fn read(&self) -> io::Result<Data> {
        self.fs.read(self)
    }

    /// Opens a file relative to the directory of this entry.
    pub fn sibling(&self, name: &str) -> Option<Entry> {
        let path = format!("{}{}{}", self.parent(), self.fs.separator(), name);
        self.fs.clone().lookup(&path)
    }

    /// Path without the location of the source, with '/' as separator.
    pub fn relative_path(&self) -> String {
        let path = self.path.strip_prefix(self.fs.root()).unwrap_or(&self.path);
        let path = path.replace(self.fs.separator(), "/");
        format!("/{}", path.trim_start_matches('/'))
    }
}

pub trait FileSystem: Send + Sync {
    /// dfVFS type indicator.
    fn type_indicator(&self) -> &'static str;
    /// Name of the file system type as shown in file stat events.
    fn type_name(&self) -> String {
        self.type_indicator().to_owned()
    }
    fn separator(&self) -> char {
        '/'
    }
    /// Text in front of the type in displayed names, such as "VSS1:".
    fn display_prefix(&self) -> String {
        String::new()
    }
    /// Path of the source within the file system.
    fn root(&self) -> &str {
        ""
    }
    /// Serialized parent path specification, for example of a disk image.
    fn parent_path_spec(&self) -> Option<&str> {
        None
    }
    /// File that contains the file system, for example a compressed file.
    fn container(&self) -> Option<&Entry> {
        None
    }
    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>>;
    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry>;
    fn read(&self, entry: &Entry) -> io::Result<Data>;
    /// Target of a symbolic link.
    fn link(&self, _entry: &Entry) -> Option<String> {
        None
    }
}

/// Files of the system running the tool.
pub struct OsFileSystem {
    root: String,
}

impl OsFileSystem {
    pub fn new(root: &Path) -> Arc<Self> {
        Arc::new(OsFileSystem { root: root.to_string_lossy().into_owned() })
    }

    fn entry(self: Arc<Self>, path: &Path) -> Option<Entry> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        let file_type = metadata.file_type();
        let kind = if file_type.is_symlink() {
            Kind::Link
        } else if file_type.is_dir() {
            Kind::Directory
        } else {
            Kind::File
        };
        let mut entry = Entry::new(self, path.to_string_lossy().into_owned(), kind);
        entry.size = Some(metadata.len());
        set_platform_metadata(&mut entry, &metadata, path);
        Some(entry)
    }
}

#[cfg(unix)]
fn set_platform_metadata(entry: &mut Entry, metadata: &std::fs::Metadata, _path: &Path) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let file_type = metadata.file_type();
    if file_type.is_fifo() {
        entry.kind = Kind::Pipe;
    } else if file_type.is_socket() {
        entry.kind = Kind::Socket;
    } else if file_type.is_block_device() || file_type.is_char_device() {
        entry.kind = Kind::Device;
    }
    entry.inode = Some(metadata.ino());
    entry.mode = Some(metadata.mode() & 0xfff);
    entry.owner = Some(metadata.uid());
    entry.group = Some(metadata.gid());
    entry.links = Some(metadata.nlink() as u32);
    let ns = |s: i64, n: i64| Some(Dt::posix_ns(s as i128 * 1_000_000_000 + n as i128));
    entry.times.access = ns(metadata.atime(), metadata.atime_nsec());
    entry.times.change = ns(metadata.ctime(), metadata.ctime_nsec());
    entry.times.modification = ns(metadata.mtime(), metadata.mtime_nsec());
}

#[cfg(windows)]
fn set_platform_metadata(entry: &mut Entry, metadata: &std::fs::Metadata, _path: &Path) {
    use std::os::windows::fs::MetadataExt;
    entry.times.access = Some(Dt::filetime(metadata.last_access_time()));
    entry.times.creation = Some(Dt::filetime(metadata.creation_time()));
    entry.times.modification = Some(Dt::filetime(metadata.last_write_time()));
}

impl FileSystem for OsFileSystem {
    fn type_indicator(&self) -> &'static str {
        "OS"
    }
    fn separator(&self) -> char {
        std::path::MAIN_SEPARATOR
    }
    fn root(&self) -> &str {
        &self.root
    }
    fn list(self: Arc<Self>, directory: &Entry) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for item in std::fs::read_dir(&directory.path)? {
            if let Some(entry) = self.clone().entry(&item?.path()) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }
    fn lookup(self: Arc<Self>, path: &str) -> Option<Entry> {
        self.entry(Path::new(path))
    }
    fn read(&self, entry: &Entry) -> io::Result<Data> {
        let file = std::fs::File::open(&entry.path)?;
        let size = entry.size.unwrap_or(0);
        if size == 0 {
            return Ok(Data::Owned(Vec::new()));
        }
        if size < 64 * 1024 {
            let mut data = Vec::with_capacity(size as usize);
            io::Read::read_to_end(&mut &file, &mut data)?;
            return Ok(Data::Owned(data));
        }
        // The evidence is assumed not to be truncated while it is processed.
        Ok(Data::Mapped(unsafe { memmap2::Mmap::map(&file)? }))
    }
    fn link(&self, entry: &Entry) -> Option<String> {
        Some(std::fs::read_link(&entry.path).ok()?.to_string_lossy().into_owned())
    }
}

/// The decompressed contents of another file.
pub struct DerivedFileSystem {
    pub type_indicator: &'static str,
    /// Serialized path specification of the compressed file.
    pub parent: String,
    pub container: Entry,
    pub data: Arc<Data>,
}

impl DerivedFileSystem {
    /// Returns the contents of a compressed file.
    pub fn entry(container: &Entry, type_indicator: &'static str, content: Decompressed) -> Entry {
        let size = content.data.len() as u64;
        let fs = Arc::new(DerivedFileSystem {
            type_indicator,
            parent: path_spec(container),
            container: container.clone(),
            data: Arc::new(content.data),
        });
        let times = Times { modification: content.modification_time, ..Default::default() };
        Entry { size: Some(size), times, ..Entry::new(fs, container.path.clone(), Kind::File) }
    }
}

impl FileSystem for DerivedFileSystem {
    fn type_indicator(&self) -> &'static str {
        self.type_indicator
    }
    fn parent_path_spec(&self) -> Option<&str> {
        Some(&self.parent)
    }
    fn container(&self) -> Option<&Entry> {
        Some(&self.container)
    }
    fn list(self: Arc<Self>, _directory: &Entry) -> io::Result<Vec<Entry>> {
        Ok(Vec::new())
    }
    fn lookup(self: Arc<Self>, _path: &str) -> Option<Entry> {
        None
    }
    fn read(&self, _entry: &Entry) -> io::Result<Data> {
        Ok(Data::Slice(self.data.clone(), 0, self.data.len()))
    }
}
