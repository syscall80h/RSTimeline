//! Sources: directories, archives, storage media images and other files.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context, Result};

use crate::apfs::{self, ApfsFileSystem};
use crate::archive::{archive_type, ArchiveFileSystem};
use crate::compression::decompress_stream;
use crate::engine::path_spec;
use crate::ext::ExtFileSystem;
use crate::fat::FatFileSystem;
use crate::hfs::HfsFileSystem;
use crate::image::{Image, Volume};
use crate::iso9660::IsoFileSystem;
use crate::ntfs_volume::NtfsFileSystem;
use crate::vfs::{DerivedFileSystem, Entry, FileSystem, Kind, OsFileSystem};
use crate::xfs::XfsFileSystem;

/// Selection of partitions, volumes or snapshots by number.
#[derive(Clone)]
pub enum Selection {
    All,
    Numbers(Vec<usize>),
}

impl Selection {
    /// Parses a list such as "1,3..5", "p1" or "all".
    pub fn parse(text: &str) -> std::result::Result<Selection, String> {
        let number = |text: &str| text.trim_start_matches(|c: char| c.is_ascii_alphabetic()).parse::<usize>();
        let mut numbers = Vec::new();
        for item in text.split(',').map(str::trim) {
            match item {
                "all" => return Ok(Selection::All),
                "none" => {}
                _ => {
                    let (first, last) = item.split_once("..").unwrap_or((item, item));
                    match (number(first), number(last)) {
                        (Ok(first), Ok(last)) => numbers.extend(first..=last.min(first + 1000)),
                        _ => return Err(format!("unsupported number: {}", item)),
                    }
                }
            }
        }
        Ok(Selection::Numbers(numbers))
    }

    fn contains(&self, number: usize) -> bool {
        match self {
            Selection::All => true,
            Selection::Numbers(numbers) => numbers.contains(&number),
        }
    }
}

pub struct Selections {
    pub partitions: Selection,
    pub volumes: Selection,
    pub snapshots: Selection,
    /// Do not process the current state of a volume with selected snapshots.
    pub only_snapshots: bool,
}

/// Opens a source and returns the root directories of its file systems, or the file itself.
pub fn open(path: &Path, selections: &Selections) -> Result<Vec<Entry>> {
    let file = OsFileSystem::new(path).lookup(&path.to_string_lossy()).context("unable to open source")?;
    if file.kind == Kind::Directory {
        return Ok(vec![file]);
    }
    let data = file.read().context("unable to read source")?;
    let (container, data) = match decompress_stream(&data) {
        Some((type_indicator, content)) => {
            let content = DerivedFileSystem::entry(&file, type_indicator, content.context("unable to decompress source")?);
            let data = content.read()?;
            (content, data)
        }
        None => (file.clone(), data),
    };
    if archive_type(&data).is_some() {
        return Ok(vec![ArchiveFileSystem::open(&container, Arc::new(data)).context("unable to read archive")?]);
    }
    let image = Image::open(path).context("unable to read image")?;
    let is_raw = image.type_indicator == "RAW";
    let spec = match is_raw && !has_raw_name(path) {
        true => path_spec(&file),
        false => format!(
            "{{\"__type__\": \"PathSpec\", \"parent\": {}, \"type_indicator\": \"{}\"}}",
            path_spec(&file), image.type_indicator
        ),
    };
    let mut roots = Vec::new();
    open_volume(Volume::new(image, spec), selections, 0, &mut roots)?;
    match roots.is_empty() {
        true if is_raw => Ok(vec![file]),
        true => bail!("the image has no supported file system"),
        false => Ok(roots),
    }
}

/// Determines if Plaso considers a file a raw image by its name, which is visible in the path specifications.
fn has_raw_name(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    match name.rsplit_once('.') {
        Some((_, extension)) => {
            let is_first_segment = extension.bytes().all(|c| c == b'a') || extension.bytes().all(|c| c == b'A');
            let extensions = ["dd", "dmg", "img", "raw"];
            is_first_segment || matches!(extension.parse(), Ok(0 | 1)) || extensions.contains(&extension.to_lowercase().as_str())
        }
        None => {
            let number = name.trim_start_matches(|c: char| !c.is_ascii_digit());
            name.ends_with("aa") || name.ends_with("AA") || matches!(number.parse(), Ok(0 | 1))
        }
    }
}

fn open_volume(volume: Volume, selections: &Selections, depth: usize, roots: &mut Vec<Entry>) -> Result<()> {
    const MAXIMUM_DEPTH: usize = 4;
    let mut start = vec![0; volume.size.min(4096) as usize];
    volume.read_at(0, &mut start).context("unable to read volume")?;
    if NtfsFileSystem::is_supported(&start) {
        return open_ntfs(volume, selections, roots);
    }
    if ExtFileSystem::is_supported(&start) {
        roots.push(ExtFileSystem::open(volume).context("unable to read EXT file system")?);
        return Ok(());
    }
    if FatFileSystem::is_supported(&start) {
        roots.push(FatFileSystem::open(volume).context("unable to read FAT file system")?);
        return Ok(());
    }
    if XfsFileSystem::is_supported(&start) {
        roots.push(XfsFileSystem::open(volume).context("unable to read XFS file system")?);
        return Ok(());
    }
    if HfsFileSystem::is_supported(&start) {
        roots.push(HfsFileSystem::open(volume).context("unable to read HFS+ file system")?);
        return Ok(());
    }
    if apfs::is_container(&start) {
        return open_apfs(&volume, selections, roots);
    }
    if let Some(name) = unsupported_file_system(&start) {
        eprintln!("{}: {} is not supported, skipped", if volume.name.is_empty() { "image" } else { &volume.name }, name);
        return Ok(());
    }
    if depth == MAXIMUM_DEPTH {
        return Ok(());
    }
    let number_of_roots = roots.len();
    for (index, volume) in volume.volumes().context("unable to read partitions")?.into_iter().flatten().enumerate() {
        let selection = if volume.name.starts_with("lvm") { &selections.volumes } else { &selections.partitions };
        if !selection.contains(index + 1) {
            continue;
        }
        // The other partitions are still processed when one is corrupted.
        let name = volume.name.clone();
        if let Err(error) = open_volume(volume, selections, depth + 1, roots) {
            eprintln!("{}: {:#}", name, error);
        }
    }
    if IsoFileSystem::is_supported(&volume) {
        if roots.len() == number_of_roots {
            roots.push(IsoFileSystem::open(volume).context("unable to read ISO 9660 file system")?);
        } else {
            // It can be the remainder of an image that was written to the disk before.
            eprintln!("ISO 9660 file system besides partitions skipped, use --partitions none to process it instead");
        }
    }
    Ok(())
}

fn open_apfs(container: &Volume, selections: &Selections, roots: &mut Vec<Entry>) -> Result<()> {
    for (index, volume) in apfs::volumes(container).context("unable to read APFS container")?.into_iter().enumerate() {
        if !selections.volumes.contains(index + 1) {
            continue;
        }
        // The other volumes are still processed when one is corrupted.
        let name = volume.name.clone();
        match ApfsFileSystem::open(volume) {
            Ok(Some(root)) => roots.push(root),
            Ok(None) => eprintln!("{}: encrypted volumes are not supported, skipped", name),
            Err(error) => eprintln!("{}: unable to read APFS file system: {}", name, error),
        }
    }
    Ok(())
}

fn open_ntfs(volume: Volume, selections: &Selections, roots: &mut Vec<Entry>) -> Result<()> {
    let snapshots = volume.snapshots().unwrap_or_else(|error| {
        eprintln!("unable to read volume shadow copies: {}", error);
        Vec::new()
    });
    let count = snapshots.len();
    let selected: Vec<Volume> = snapshots
        .into_iter()
        .enumerate()
        .filter(|(index, _)| selections.snapshots.contains(index + 1))
        .filter_map(|(_, snapshot)| snapshot)
        .collect();
    if count > 0 && selected.is_empty() {
        eprintln!("{} volume shadow copies found, use --vss-stores to process them", count);
    }
    if selected.is_empty() || !selections.only_snapshots {
        roots.push(NtfsFileSystem::open(volume).context("unable to read NTFS file system")?);
    }
    for snapshot in selected {
        let name = snapshot.name.clone();
        match NtfsFileSystem::open(snapshot) {
            Ok(root) => roots.push(root),
            Err(error) => eprintln!("{}: unable to read NTFS file system: {}", name, error),
        }
    }
    Ok(())
}

fn unsupported_file_system(start: &[u8]) -> Option<&'static str> {
    const SIGNATURES: [(usize, &[u8], &str); 3] = [
        (3, b"-FVE-FS-", "BitLocker"),
        (3, b"ReFS\0", "ReFS"),
        (0, b"LUKS\xba\xbe", "LUKS"),
    ];
    let signature = SIGNATURES.iter().find(|(offset, signature, _)| {
        start.get(*offset..).is_some_and(|data| data.starts_with(signature))
    });
    signature.map(|(_, _, name)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_selections() {
        let numbers = |text| match Selection::parse(text) {
            Ok(Selection::Numbers(numbers)) => numbers,
            _ => panic!("unexpected selection: {}", text),
        };
        assert_eq!(numbers("1,3..5"), [1, 3, 4, 5]);
        assert_eq!(numbers("p1, p2"), [1, 2]);
        assert!(numbers("none").is_empty());
        assert!(matches!(Selection::parse("all"), Ok(Selection::All)));
        assert!(Selection::parse("x").is_err());
    }
}
