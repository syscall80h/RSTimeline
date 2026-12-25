//! Storage media images, partitions and logical volumes.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::bytes::{guid, Bytes, Truncated};
use crate::compression::{self, build_data};
use crate::plist::Plist;
use crate::vfs::{Data, FileSystem, OsFileSystem};
use crate::vshadow::Snapshot;

const SECTOR_SIZE: u64 = 512;
const NUMBER_OF_CACHED_CHUNKS: usize = 1024;
const NUMBER_OF_CACHED_RUNS: usize = 128;

/// Types of the parts of an Apple disk image, others are compressed.
const UDIF_ZERO: u32 = 0;
const UDIF_STORED: u32 = 1;
const UDIF_IGNORED: u32 = 2;
const UDIF_COMMENT: u32 = 0x7fff_fffe;
const UDIF_END: u32 = 0xffff_ffff;

/// Location of a chunk: the kind (2 bits), segment file (14 bits) and offset (48 bits).
type Chunk = u64;
const ZERO: Chunk = 0;
const STORED: Chunk = 1 << 62;
const ZLIB: Chunk = 2 << 62;
const DEFLATE: Chunk = 3 << 62;
const KIND_MASK: Chunk = 3 << 62;
const OFFSET_MASK: Chunk = (1 << 48) - 1;

type CachedChunk = Mutex<Option<(u64, Arc<Vec<u8>>)>>;

/// Part of an Apple disk image, the sizes of which differ.
struct Run {
    /// Offset in the uncompressed image.
    start: u64,
    size: u64,
    kind: u32,
    offset: usize,
    stored_size: usize,
}

/// An image, which consists of chunks that can be compressed.
pub struct Image {
    /// dfVFS type indicator.
    pub type_indicator: &'static str,
    pub size: u64,
    segments: Vec<Arc<Data>>,
    chunk_size: u64,
    chunks: Vec<Chunk>,
    /// Used instead of chunks by Apple disk images.
    runs: Vec<Run>,
    cache: Vec<CachedChunk>,
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

impl From<Truncated> for io::Error {
    fn from(_: Truncated) -> Self {
        io::ErrorKind::UnexpectedEof.into()
    }
}

impl Image {
    /// Opens an image, the type of which is determined by its signature.
    pub fn open(path: &Path) -> io::Result<Image> {
        let data = map(path)?;
        let image = |type_indicator, size, chunk_size, chunks| Image {
            type_indicator,
            size,
            segments: vec![data.clone()],
            chunk_size,
            chunks,
            runs: Vec::new(),
            cache: (0..NUMBER_OF_CACHED_CHUNKS).map(|_| Mutex::default()).collect(),
        };
        let footer = data.tail(data.len().saturating_sub(512));
        if data.starts_with(b"EVF\x09\x0d\x0a\xff\0") {
            let mut segments = vec![data.clone()];
            for path in ewf_segment_paths(path) {
                segments.push(map(&path)?);
            }
            let (size, chunk_size, chunks) = read_ewf(&segments)?;
            Ok(Image { segments, ..image("EWF", size, chunk_size, chunks) })
        } else if data.starts_with(b"EVF2") {
            Err(invalid("EWF version 2 is not supported"))
        } else if data.starts_with(b"QFI\xfb") {
            let (size, chunk_size, chunks) = read_qcow(&data)?;
            Ok(image("QCOW", size, chunk_size, chunks))
        } else if data.starts_with(b"vhdxfile") {
            let (size, chunk_size, chunks) = read_vhdx(&data)?;
            Ok(image("VHDI", size, chunk_size, chunks))
        } else if data.starts_with(b"KDMV") || data.starts_with(b"# Disk DescriptorFile") {
            let (segments, (size, chunk_size, chunks)) = read_vmdk(path, &data)?;
            Ok(Image { segments, ..image("VMDK", size, chunk_size, chunks) })
        } else if footer.starts_with(b"conectix") {
            let (size, chunk_size, chunks) = read_vhd(&data, footer)?;
            Ok(image("VHDI", size, chunk_size, chunks))
        } else if footer.starts_with(b"koly") {
            let runs = read_udif(&data, footer)?;
            let size = runs.last().map_or(0, |run| run.start + run.size);
            Ok(Image { runs, ..image("MODI", size, 1, Vec::new()) })
        } else {
            let mut segments = vec![data.clone()];
            for path in raw_segment_paths(path) {
                segments.push(map(&path)?);
            }
            let size = segments.iter().map(|segment| segment.len() as u64).sum();
            let chunks = (0..segments.len() as u64).map(|segment| STORED | segment << 48).collect();
            Ok(Image { segments, ..image("RAW", size, (data.len() as u64).max(1), chunks) })
        }
    }

    fn data(&self, chunk: Chunk) -> &[u8] {
        self.segments[(chunk >> 48 & 0x3fff) as usize].tail((chunk & OFFSET_MASK) as usize)
    }

    /// Returns the contents of a compressed chunk.
    fn decompress(&self, index: u64) -> io::Result<Arc<Vec<u8>>> {
        let slot = &self.cache[index as usize % self.cache.len()];
        if let Some((_, chunk)) = slot.lock().unwrap().as_ref().filter(|(cached, _)| *cached == index) {
            return Ok(chunk.clone());
        }
        let chunk = self.chunks[index as usize];
        let mut data = Vec::with_capacity(self.chunk_size as usize);
        if chunk & KIND_MASK == ZLIB {
            flate2::read::ZlibDecoder::new(self.data(chunk)).take(self.chunk_size).read_to_end(&mut data)?;
        } else {
            // The compressed data is padded, hence an error at the end is ignored.
            let _ = flate2::read::DeflateDecoder::new(self.data(chunk)).take(self.chunk_size).read_to_end(&mut data);
        }
        data.resize(self.chunk_size as usize, 0);
        let data = Arc::new(data);
        *slot.lock().unwrap() = Some((index, data.clone()));
        Ok(data)
    }

    fn read_at(&self, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
        if !self.runs.is_empty() {
            return self.read_runs(offset, buffer);
        }
        while !buffer.is_empty() {
            let (index, chunk_offset) = (offset / self.chunk_size, offset % self.chunk_size);
            let size = (self.chunk_size - chunk_offset).min(buffer.len() as u64) as usize;
            let (part, rest) = buffer.split_at_mut(size);
            let chunk = *self.chunks.get(index as usize).ok_or(io::ErrorKind::UnexpectedEof)?;
            match chunk & KIND_MASK {
                ZERO => part.fill(0),
                STORED => part.copy_from_slice(self.data(chunk).at(chunk_offset as usize, size)?),
                _ => part.copy_from_slice(&self.decompress(index)?[chunk_offset as usize..][..size]),
            }
            offset += size as u64;
            buffer = rest;
        }
        Ok(())
    }

    fn read_runs(&self, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
        while !buffer.is_empty() {
            let index = self.runs.partition_point(|run| run.start + run.size <= offset);
            let run = self.runs.get(index).ok_or(io::ErrorKind::UnexpectedEof)?;
            // Ranges that are not described by a run are empty.
            let is_gap = run.start > offset;
            let run_offset = offset.saturating_sub(run.start);
            let available = if is_gap { run.start - offset } else { run.size - run_offset };
            let size = available.min(buffer.len() as u64) as usize;
            let (part, rest) = buffer.split_at_mut(size);
            match run.kind {
                _ if is_gap => part.fill(0),
                UDIF_ZERO | UDIF_IGNORED => part.fill(0),
                UDIF_STORED => part.copy_from_slice(self.segments[0].at(run.offset + run_offset as usize, size)?),
                _ => part.copy_from_slice(&self.decompress_run(index)?[run_offset as usize..][..size]),
            }
            offset += size as u64;
            buffer = rest;
        }
        Ok(())
    }

    fn decompress_run(&self, index: usize) -> io::Result<Arc<Vec<u8>>> {
        // The runs are larger than the chunks of other images.
        let slot = &self.cache[index % NUMBER_OF_CACHED_RUNS];
        if let Some((_, data)) = slot.lock().unwrap().as_ref().filter(|(cached, _)| *cached == index as u64) {
            return Ok(data.clone());
        }
        let run = &self.runs[index];
        let stored = self.segments[0].at(run.offset, run.stored_size)?;
        let mut data = match run.kind {
            0x8000_0005 => compression::zlib(stored)?,
            0x8000_0006 => compression::bzip2(stored)?,
            0x8000_0007 => compression::lzfse(stored)?,
            0x8000_0008 => compression::decompress_xz(stored)?,
            kind => return Err(invalid(format!("unsupported compression method: 0x{:08x}", kind))),
        };
        data.resize(run.size as usize, 0);
        let data = Arc::new(data);
        *slot.lock().unwrap() = Some((index as u64, data.clone()));
        Ok(data)
    }

    /// Returns data that is stored in one part, without copying it.
    fn slice(&self, offset: u64, size: usize) -> Option<Data> {
        let (index, chunk_offset) = (offset / self.chunk_size, offset % self.chunk_size);
        let count = (chunk_offset + size as u64).div_ceil(self.chunk_size).max(1);
        let chunks = self.chunks.get(index as usize..(index + count) as usize)?;
        let is_adjacent = |pair: &[Chunk]| pair[1] == pair[0] + self.chunk_size;
        if chunks[0] & KIND_MASK != STORED || !chunks.windows(2).all(is_adjacent) {
            return None;
        }
        let segment = self.segments[(chunks[0] >> 48 & 0x3fff) as usize].clone();
        let offset = (chunks[0] & OFFSET_MASK) as usize + chunk_offset as usize;
        (offset + size <= segment.len()).then_some(Data::Slice(segment, offset, size))
    }
}

/// Reads the block tables of an Apple disk image, which are in a property list.
fn read_udif(data: &[u8], footer: &[u8]) -> io::Result<Vec<Run>> {
    const MAXIMUM_RUN_SIZE: u64 = 1 << 30;
    let list = data.at(footer.u64be(216)? as usize, footer.u64be(224)? as usize)?;
    let list = Plist::parse(list).map_err(|_| invalid("unable to read property list"))?;
    let tables = list.get("resource-fork").and_then(|resources| resources.get("blkx"));
    let tables = tables.ok_or_else(|| invalid("missing block tables"))?;
    let data_offset = footer.u64be(24)?;
    let mut runs = Vec::new();
    for table in tables.array() {
        let Some(Plist::Data(table)) = table.get("Data") else { continue };
        let start = table.u64be(8)?;
        for entry in table.at(204, table.u32be(200)? as usize * 40)?.chunks_exact(40) {
            let run = Run {
                start: start.saturating_add(entry.u64be(8)?).saturating_mul(SECTOR_SIZE),
                size: entry.u64be(16)?.saturating_mul(SECTOR_SIZE),
                kind: entry.u32be(0)?,
                offset: data_offset.saturating_add(table.u64be(24)?).saturating_add(entry.u64be(24)?) as usize,
                stored_size: entry.u64be(32)? as usize,
            };
            // The other types are comments and the end of the table.
            if run.size > 0 && !matches!(run.kind, UDIF_COMMENT | UDIF_END) {
                if run.kind >> 31 == 1 && run.size > MAXIMUM_RUN_SIZE {
                    return Err(invalid("invalid block table"));
                }
                runs.push(run);
            }
        }
    }
    runs.sort_by_key(|run| run.start);
    Ok(runs)
}

fn map(path: &Path) -> io::Result<Arc<Data>> {
    let file = OsFileSystem::new(path).lookup(&path.to_string_lossy()).ok_or(io::ErrorKind::NotFound)?;
    Ok(Arc::new(file.read()?))
}

/// Returns the paths of the segments that follow "name.E01": E02 to E99, EAA to EZZ, FAA and so on.
fn ewf_segment_paths(path: &Path) -> Vec<PathBuf> {
    let Some(extension) = path.extension().and_then(|extension| extension.to_str()).filter(|e| e.ends_with("01")) else {
        return Vec::new();
    };
    let first = extension.as_bytes()[0];
    let base = if first.is_ascii_lowercase() { b'a' } else { b'A' };
    let letters = |number: u32| {
        [first + (number / 676) as u8, base + (number / 26 % 26) as u8, base + (number % 26) as u8].map(char::from)
    };
    let digits = (2..100).map(|number| format!("{}{:02}", first as char, number));
    let extensions = digits.chain((0..676 * 22).map(|number| letters(number).iter().collect()));
    extensions.map(|extension| path.with_extension(extension)).take_while(|path| path.exists()).collect()
}

/// Returns the paths of the segments that follow "name.001" or "name.000".
fn raw_segment_paths(path: &Path) -> Vec<PathBuf> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("000" | "001") => {
            let first: u32 = if path.extension().is_some_and(|extension| extension == "000") { 1 } else { 2 };
            (first..1000).map(|number| path.with_extension(format!("{:03}", number))).take_while(|p| p.exists()).collect()
        }
        _ => Vec::new(),
    }
}

/// Size of the media, size of the chunks and their locations.
type Layout = (u64, u64, Vec<Chunk>);

fn read_ewf(segments: &[Arc<Data>]) -> io::Result<Layout> {
    const DESCRIPTOR_SIZE: usize = 76;
    let (mut size, mut chunk_size) = (0, 0);
    let mut chunks = Vec::new();
    for (segment, data) in segments.iter().enumerate() {
        let mut offset = 13;
        loop {
            let descriptor = data.at(offset, DESCRIPTOR_SIZE)?;
            let next = descriptor.u64(16)? as usize;
            let section = data.tail(offset + DESCRIPTOR_SIZE);
            match crate::bytes::until_nul(&descriptor[..16]) {
                b"volume" | b"disk" if chunk_size == 0 => {
                    let bytes_per_sector = section.u32(12)? as u64;
                    chunk_size = section.u32(8)? as u64 * bytes_per_sector;
                    size = section.u64(16)? * bytes_per_sector;
                    if !(1..=1 << 30).contains(&chunk_size) {
                        return Err(invalid("unsupported chunk size"));
                    }
                }
                b"table" => {
                    let base_offset = section.u64(8)?;
                    for entry in section.at(24, section.u32(0)? as usize * 4)?.chunks_exact(4) {
                        let entry = entry.u32(0)? as u64;
                        let kind = if entry >> 31 != 0 { ZLIB } else { STORED };
                        chunks.push(kind | (segment as u64) << 48 | (base_offset + (entry & 0x7fff_ffff)) & OFFSET_MASK);
                    }
                }
                b"next" | b"done" => break,
                _ => {}
            }
            if next <= offset {
                break;
            }
            offset = next;
        }
    }
    if chunk_size == 0 {
        return Err(invalid("missing volume section"));
    }
    if (chunks.len() as u64) < size.div_ceil(chunk_size) {
        return Err(invalid("missing segment files"));
    }
    Ok((size, chunk_size, chunks))
}

fn read_qcow(data: &[u8]) -> io::Result<Layout> {
    if data.u32be(4)? < 2 || data.u64be(8)? != 0 || data.u32be(32)? != 0 {
        return Err(invalid("QCOW version 1, encryption and backing files are not supported"));
    }
    let cluster_bits = data.u32be(20)?;
    if !(9..=21).contains(&cluster_bits) {
        return Err(invalid("unsupported cluster size"));
    }
    const HOST_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
    let size = data.u64be(24)?;
    let cluster_size = 1 << cluster_bits;
    let mut chunks = Vec::new();
    for entry in data.at(data.u64be(40)? as usize, data.u32be(36)? as usize * 8)?.chunks_exact(8) {
        let offset = entry.u64be(0)? & HOST_OFFSET_MASK;
        if offset == 0 {
            chunks.resize(chunks.len() + cluster_size as usize / 8, ZERO);
            continue;
        }
        for entry in data.at(offset as usize, cluster_size as usize)?.chunks_exact(8) {
            let entry = entry.u64be(0)?;
            chunks.push(if entry >> 62 & 1 != 0 {
                DEFLATE | entry & ((1 << (62 - (cluster_bits - 8))) - 1) & OFFSET_MASK
            } else if entry & HOST_OFFSET_MASK == 0 || entry & 1 != 0 {
                ZERO
            } else {
                STORED | entry & HOST_OFFSET_MASK & OFFSET_MASK
            });
        }
    }
    Ok((size, cluster_size, chunks))
}

fn read_vhd(data: &[u8], footer: &[u8]) -> io::Result<Layout> {
    const FIXED: u32 = 2;
    const DYNAMIC: u32 = 3;
    let size = footer.u64be(48)?;
    match footer.u32be(60)? {
        FIXED => Ok((size, size.max(1), vec![STORED])),
        DYNAMIC => {
            let header = data.tail(footer.u64be(16)? as usize);
            let block_size = header.u32be(32)? as u64;
            if block_size < SECTOR_SIZE {
                return Err(invalid("unsupported block size"));
            }
            let bitmap_size = (block_size / SECTOR_SIZE).div_ceil(8).next_multiple_of(SECTOR_SIZE);
            let table = data.at(header.u64be(16)? as usize, header.u32be(28)? as usize * 4)?;
            let chunk = |entry: &[u8]| match entry.u32be(0) {
                Ok(sector) if sector != u32::MAX => STORED | (sector as u64 * SECTOR_SIZE + bitmap_size),
                _ => ZERO,
            };
            Ok((size, block_size, table.chunks_exact(4).map(chunk).collect()))
        }
        _ => Err(invalid("differential disk images are not supported")),
    }
}

fn read_vhdx(data: &[u8]) -> io::Result<Layout> {
    const REGION_TABLE: usize = 192 * 1024;
    let regions = data.tail(REGION_TABLE);
    let (mut table, mut metadata) = (None, None);
    for index in 0..regions.u32(8)?.min(2047) as usize {
        let entry = regions.at(16 + index * 32, 32)?;
        let region = Some(data.tail(entry.u64(16)? as usize));
        match guid(&entry[..16]).as_str() {
            "2dc27766-f623-4200-9d64-115e9bfd4a08" => table = region,
            "8b7ca206-4790-4b9a-b8fe-575f050f886e" => metadata = region,
            _ => {}
        }
    }
    let (table, metadata) = table.zip(metadata).ok_or_else(|| invalid("missing regions"))?;
    let (mut size, mut block_size, mut sector_size) = (0, 0, SECTOR_SIZE);
    for index in 0..metadata.u16(10)? as usize {
        let entry = metadata.at(32 + index * 32, 32)?;
        let item = metadata.tail(entry.u32(16)? as usize);
        match guid(&entry[..16]).as_str() {
            "caa16737-fa36-4d43-b3b6-33f0aa44e76b" => {
                block_size = item.u32(0)? as u64;
                if item.u32(4)? & 2 != 0 {
                    return Err(invalid("differential disk images are not supported"));
                }
            }
            "2fa54224-cd1b-4876-b211-5dbed83bf4b8" => size = item.u64(0)?,
            "8141bf1d-a96f-4709-ba47-f233a8faab5f" => sector_size = item.u32(0)? as u64,
            _ => {}
        }
    }
    if block_size == 0 {
        return Err(invalid("missing block size"));
    }
    // Every group of blocks is followed by an entry for a bitmap.
    let blocks_per_group = ((sector_size << 23) / block_size).max(1);
    let chunk = |index: u64| -> io::Result<Chunk> {
        let entry = table.u64((index + index / blocks_per_group) as usize * 8)?;
        let is_present = matches!(entry & 7, 6 | 7);
        Ok(if is_present { STORED | entry >> 20 << 20 & OFFSET_MASK } else { ZERO })
    };
    Ok((size, block_size, (0..size.div_ceil(block_size)).map(chunk).collect::<io::Result<_>>()?))
}

/// Reads a VMware disk, which can consist of several files that are listed in a descriptor.
fn read_vmdk(path: &Path, data: &Arc<Data>) -> io::Result<(Vec<Arc<Data>>, Layout)> {
    let descriptor = match data.starts_with(b"KDMV") {
        true => data.at(data.u64(28)? as usize * 512, data.u64(36)? as usize * 512)?,
        false => &data[..data.len().min(1 << 20)],
    };
    let descriptor = String::from_utf8_lossy(crate::bytes::until_nul(descriptor)).into_owned();
    let parent = descriptor.lines().filter_map(|line| line.trim().strip_prefix("parentCID=")).next();
    if parent.is_some_and(|parent| !parent.eq_ignore_ascii_case("ffffffff")) {
        return Err(invalid("differential disk images are not supported"));
    }
    let mut segments = Vec::new();
    let (mut size, mut chunk_size, mut chunks) = (0, 64 << 10, Vec::new());
    let add_sparse = |data: &Arc<Data>, segments: &mut Vec<Arc<Data>>| -> io::Result<Layout> {
        segments.push(data.clone());
        read_vmdk_extent(data, segments.len() as u64 - 1)
    };
    if data.starts_with(b"KDMV") {
        let layout = add_sparse(data, &mut segments)?;
        return Ok((segments, layout));
    }
    // Such as: RW 4192256 SPARSE "name-s001.vmdk"
    for line in descriptor.lines().filter(|line| ["RW ", "RDONLY "].iter().any(|access| line.starts_with(access))) {
        let mut fields = line.split_whitespace();
        let sectors: u64 = fields.nth(1).and_then(|field| field.parse().ok()).ok_or_else(|| invalid("invalid extent"))?;
        let extent_type = fields.next().unwrap_or("").to_owned();
        let extent_size = sectors * SECTOR_SIZE;
        if size % chunk_size != 0 {
            return Err(invalid("unsupported size of an extent"));
        }
        let file = line.split('"').nth(1).map(|name| path.with_file_name(name));
        match (extent_type.as_str(), file) {
            ("ZERO", _) => chunks.resize(chunks.len() + extent_size.div_ceil(chunk_size) as usize, ZERO),
            ("SPARSE", Some(file)) => {
                let (_, extent_chunk_size, extent_chunks) = add_sparse(&map(&file)?, &mut segments)?;
                if extent_chunk_size != chunk_size && !chunks.is_empty() {
                    return Err(invalid("unsupported size of the grains"));
                }
                chunk_size = extent_chunk_size;
                chunks.extend(extent_chunks);
            }
            ("FLAT" | "VMFS", Some(file)) => {
                let start = line.rsplit('"').next().and_then(|field| field.trim().parse::<u64>().ok()).unwrap_or(0);
                let segment = STORED | (segments.len() as u64) << 48;
                segments.push(map(&file)?);
                let count = extent_size.div_ceil(chunk_size);
                chunks.extend((0..count).map(|index| segment | (start * SECTOR_SIZE + index * chunk_size)));
            }
            _ => return Err(invalid(format!("unsupported extent: {}", extent_type))),
        }
        size += extent_size;
    }
    Ok((segments, (size, chunk_size, chunks)))
}

fn read_vmdk_extent(data: &[u8], segment: u64) -> io::Result<Layout> {
    const COMPRESSED: u32 = 0x10000;
    const NO_DIRECTORY: u64 = u64::MAX;
    const ENTRIES_PER_TABLE: usize = 512;
    let mut header = data;
    if data.u64(56)? == NO_DIRECTORY {
        // The header of a disk that was written as a stream is repeated at the end.
        header = data.tail(data.len().saturating_sub(1024));
    }
    let (size, chunk_size) = (header.u64(12)? * SECTOR_SIZE, header.u64(20)? * SECTOR_SIZE);
    if !header.starts_with(b"KDMV") || !(4096..=1 << 30).contains(&chunk_size) || header.u32(44)? != ENTRIES_PER_TABLE as u32 {
        return Err(invalid("unsupported sparse extent"));
    }
    let is_compressed = header.u32(8)? & COMPRESSED != 0;
    let count = size.div_ceil(chunk_size) as usize;
    let directory = data.tail(header.u64(56)? as usize * 512);
    let mut chunks = Vec::with_capacity(count);
    for index in 0..count.div_ceil(ENTRIES_PER_TABLE) {
        let table = match directory.u32(index * 4)? {
            0 => &[0; ENTRIES_PER_TABLE * 4],
            sector => data.at(sector as usize * 512, ENTRIES_PER_TABLE * 4)?,
        };
        for entry in table.chunks_exact(4) {
            chunks.push(match entry.u32(0)? as u64 * SECTOR_SIZE {
                // The first sector is in use, hence it indicates data that is zero.
                0 | SECTOR_SIZE => ZERO,
                // Compressed data follows the sector number and the size of the data.
                offset if is_compressed => ZLIB | segment << 48 | (offset + 12),
                offset => STORED | segment << 48 | offset,
            });
        }
    }
    chunks.truncate(count);
    Ok((size, chunk_size, chunks))
}

/// Part of a volume: the offsets in the volume and in the image and the size.
#[derive(Clone)]
struct Extent {
    offset: u64,
    image_offset: u64,
    size: u64,
}

/// A partition, logical volume or entire image.
#[derive(Clone)]
pub struct Volume {
    image: Arc<Image>,
    extents: Vec<Extent>,
    /// State of the volume that is read instead of the current one.
    snapshot: Option<Arc<Snapshot>>,
    pub size: u64,
    /// Name of the partition, logical volume or snapshot.
    pub name: String,
    /// Serialized path specification.
    pub path_spec: String,
}

impl Volume {
    /// Returns the volume of an entire image.
    pub fn new(image: Image, path_spec: String) -> Volume {
        let size = image.size;
        let extents = vec![Extent { offset: 0, image_offset: 0, size }];
        Volume { image: Arc::new(image), extents, snapshot: None, size, name: String::new(), path_spec }
    }

    pub fn read_at(&self, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
        let Some(snapshot) = &self.snapshot else { return self.read_current(offset, buffer) };
        while !buffer.is_empty() {
            let (location, size) = snapshot.locate(offset);
            let size = size.min(buffer.len() as u64) as usize;
            let (part, rest) = buffer.split_at_mut(size);
            match location {
                Some(location) => self.read_current(location, part)?,
                None => part.fill(0),
            }
            offset += size as u64;
            buffer = rest;
        }
        Ok(())
    }

    fn read_current(&self, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
        while !buffer.is_empty() {
            let extent = self.extent(offset).ok_or(io::ErrorKind::UnexpectedEof)?;
            let extent_offset = offset - extent.offset;
            let size = (extent.size - extent_offset).min(buffer.len() as u64) as usize;
            let (part, rest) = buffer.split_at_mut(size);
            self.image.read_at(extent.image_offset + extent_offset, part)?;
            offset += size as u64;
            buffer = rest;
        }
        Ok(())
    }

    pub fn read(&self, offset: u64, size: usize) -> io::Result<Vec<u8>> {
        let mut data = vec![0; size];
        self.read_at(offset, &mut data)?;
        Ok(data)
    }

    /// Returns data that is stored in one part, without copying it.
    pub fn slice(&self, mut offset: u64, size: usize) -> Option<Data> {
        if let Some(snapshot) = &self.snapshot {
            let (location, mut end) = snapshot.locate(offset);
            let location = location?;
            while end < size as u64 {
                let (next, next_size) = snapshot.locate(offset + end);
                if next != Some(location + end) {
                    return None;
                }
                end += next_size;
            }
            offset = location;
        }
        let extent = self.extent(offset)?;
        let extent_offset = offset - extent.offset;
        if extent_offset + size as u64 > extent.size {
            return None;
        }
        self.image.slice(extent.image_offset + extent_offset, size)
    }

    /// Reads data that is stored in parts: the offset in the data, size and location of each.
    pub fn read_parts(&self, parts: &[(u64, u64, u64)], size: u64) -> io::Result<Data> {
        // The size of a sparse file can be corrupted, processing exbibytes of zeros would never end.
        const MAXIMUM_SPARSE_SIZE: u64 = 1 << 40;
        if size > self.size.max(MAXIMUM_SPARSE_SIZE) {
            return Err(invalid("sparse file is too large"));
        }
        if let [(0, part_size, location)] = parts {
            if let Some(data) = Some(size).filter(|size| part_size >= size).and_then(|size| self.slice(*location, size as usize)) {
                return Ok(data);
            }
        }
        build_data(size, |data| {
            for (offset, part_size, location) in parts {
                let end = offset.saturating_add(*part_size).min(size) as usize;
                self.read_at(*location, &mut data[(*offset).min(size) as usize..end])?;
            }
            Ok(())
        })
    }

    fn extent(&self, offset: u64) -> Option<&Extent> {
        self.extents.iter().find(|extent| (extent.offset..extent.offset + extent.size).contains(&offset))
    }

    /// Returns a part of the volume, or none if it is outside of the volume.
    fn part(&self, extents: Vec<Extent>, name: String, path_spec: String) -> Option<Volume> {
        let mut parts = Vec::new();
        let mut size = 0;
        for extent in extents {
            let mut rest = extent.size;
            while rest > 0 {
                let start = extent.image_offset + extent.size - rest;
                let source = self.extent(start)?;
                let part_size = rest.min(source.offset + source.size - start);
                parts.push(Extent { offset: size, image_offset: source.image_offset + start - source.offset, size: part_size });
                size += part_size;
                rest -= part_size;
            }
        }
        Some(Volume { image: self.image.clone(), extents: parts, snapshot: None, size, name, path_spec })
    }

    /// Returns the snapshots of the volume from old to new, or none for those without data.
    pub fn snapshots(&self) -> io::Result<Vec<Option<Volume>>> {
        let snapshots = Snapshot::read_all(self)?.into_iter().enumerate();
        let volume = |(index, snapshot): (usize, Option<Snapshot>)| {
            let path_spec = format!(
                "{{\"__type__\": \"PathSpec\", \"location\": \"/vss{}\", \"parent\": {}, \"store_index\": {}, \"type_indicator\": \"VSHADOW\"}}",
                index + 1, self.path_spec, index
            );
            let snapshot = Some(Arc::new(snapshot?));
            Some(Volume { snapshot, name: format!("vss{}", index + 1), path_spec, ..self.clone() })
        };
        Ok(snapshots.map(volume).collect())
    }

    pub fn is_snapshot(&self) -> bool {
        self.snapshot.is_some()
    }

    fn partition(&self, offset: u64, size: u64, name: String, path_spec: String) -> Option<Volume> {
        // The end of the image can be missing.
        let size = size.min(self.size.checked_sub(offset)?);
        self.part(vec![Extent { offset: 0, image_offset: offset, size }], name, path_spec)
    }

    /// Returns the partitions or logical volumes, none if this is neither a disk nor a physical volume.
    pub fn volumes(&self) -> io::Result<Option<Vec<Volume>>> {
        let start = self.read(0, self.size.min(8192) as usize)?;
        for sector_size in [512, 4096] {
            if start.at(sector_size, 8).is_ok_and(|signature| signature == b"EFI PART") {
                return self.gpt_partitions(sector_size as u64).map(Some);
            }
        }
        if let Some(label) = start.chunks_exact(512).take(4).position(|sector| sector.starts_with(b"LABELONE")) {
            return self.logical_volumes(label as u64 * SECTOR_SIZE).map(Some);
        }
        if start.starts_with(b"ER") {
            for sector_size in [512, 2048] {
                if start.at(sector_size, 2).is_ok_and(|signature| signature == b"PM") {
                    return self.apple_partitions(sector_size as u64).map(Some);
                }
            }
        }
        if start.at(510, 2).is_ok_and(|signature| signature == b"\x55\xaa") {
            let partitions = self.mbr_partitions()?;
            return Ok(Some(partitions).filter(|partitions| !partitions.is_empty()));
        }
        Ok(None)
    }

    fn gpt_partitions(&self, sector_size: u64) -> io::Result<Vec<Volume>> {
        const MAXIMUM_ENTRIES: u32 = 1024;
        let header = self.read(sector_size, 512)?;
        let entry_size = header.u32(84)? as usize;
        let count = header.u32(80)?.min(MAXIMUM_ENTRIES) as usize;
        let entries = self.read(header.u64(72)? * sector_size, entry_size * count)?;
        let mut volumes = Vec::new();
        for (index, entry) in entries.chunks_exact(entry_size.max(48)).enumerate() {
            if entry[..16].iter().all(|byte| *byte == 0) {
                continue;
            }
            let (first, last) = (entry.u64(32)?, entry.u64(40)?);
            let name = format!("p{}", index + 1);
            let path_spec = format!(
                "{{\"__type__\": \"PathSpec\", \"entry_index\": {}, \"location\": \"/{}\", \"parent\": {}, \"type_indicator\": \"GPT\"}}",
                index, name, self.path_spec
            );
            let size = (last + 1).saturating_sub(first) * sector_size;
            volumes.extend(self.partition(first * sector_size, size, name, path_spec));
        }
        Ok(volumes)
    }

    fn apple_partitions(&self, sector_size: u64) -> io::Result<Vec<Volume>> {
        const MAXIMUM_ENTRIES: u32 = 1024;
        let count = self.read(sector_size, 512)?.u32be(4)?.min(MAXIMUM_ENTRIES) as u64;
        let mut volumes = Vec::new();
        // The first entry is that of the partition map itself.
        for index in 1..count {
            let entry = self.read((index + 1) * sector_size, 512)?;
            if !entry.starts_with(b"PM") {
                break;
            }
            let name = format!("p{}", index);
            let path_spec = format!(
                "{{\"__type__\": \"PathSpec\", \"entry_index\": {}, \"location\": \"/{}\", \"parent\": {}, \"type_indicator\": \"APM\"}}",
                index - 1, name, self.path_spec
            );
            let (first, size) = (entry.u32be(8)? as u64 * sector_size, entry.u32be(12)? as u64 * sector_size);
            volumes.extend(self.partition(first, size, name, path_spec));
        }
        Ok(volumes)
    }

    /// Reads the master boot record and numbers the partitions like The Sleuth Kit.
    fn mbr_partitions(&self) -> io::Result<Vec<Volume>> {
        const EXTENDED_TYPES: [u8; 3] = [0x05, 0x0f, 0x85];
        const MAXIMUM_TABLES: usize = 256;
        // The first sector, size in sectors and if it is a partition or only metadata.
        let mut parts: Vec<(u64, u64, bool)> = Vec::new();
        let mut tables = vec![0];
        let mut extended_start = 0;
        let mut index = 0;
        while index < tables.len().min(MAXIMUM_TABLES) {
            let table = tables[index];
            index += 1;
            let Ok(sector) = self.read(table * SECTOR_SIZE, 512) else { break };
            if sector.at(510, 2)? != b"\x55\xaa" {
                break;
            }
            parts.push((table, 1, false));
            for entry in sector[446..510].chunks_exact(16) {
                let (start, size) = (entry.u32(8)? as u64, entry.u32(12)? as u64);
                if size == 0 || entry[0] & 0x7f != 0 {
                    continue;
                }
                if EXTENDED_TYPES.contains(&entry[4]) {
                    let start = extended_start + start;
                    if table == 0 {
                        extended_start = start;
                    }
                    parts.push((start, size, false));
                    if !tables.contains(&start) {
                        tables.push(start);
                    }
                } else if (table + start) * SECTOR_SIZE < self.size {
                    parts.push((table + start, size, true));
                }
            }
        }
        parts.sort_by_key(|part| part.0);
        let mut end = 0;
        let mut gaps = Vec::new();
        for (start, size, _) in parts.iter().filter(|part| part.2) {
            if *start > end {
                gaps.push((end, start - end, false));
            }
            end = end.max(start + size);
        }
        parts.extend(gaps);
        parts.sort_by_key(|part| part.0);
        let mut volumes = Vec::new();
        for (part_index, (start, size, _)) in parts.into_iter().enumerate().filter(|(_, part)| part.2) {
            let name = format!("p{}", volumes.len() + 1);
            let path_spec = format!(
                "{{\"__type__\": \"PathSpec\", \"location\": \"/{}\", \"parent\": {}, \"part_index\": {}, \"sector_size\": {}, \"start_offset\": {}, \"type_indicator\": \"TSK_PARTITION\"}}",
                name, self.path_spec, part_index, SECTOR_SIZE, start * SECTOR_SIZE
            );
            volumes.extend(self.partition(start * SECTOR_SIZE, size * SECTOR_SIZE, name, path_spec));
        }
        Ok(volumes)
    }

    /// Reads the linear logical volumes that are stored in this physical volume.
    fn logical_volumes(&self, label_offset: u64) -> io::Result<Vec<Volume>> {
        let label = self.read(label_offset, 512)?;
        let header = label.tail(label.u32(20)? as usize);
        let mut offset = 40;
        while header.u64(offset)? != 0 {
            offset += 16;
        }
        let area_offset = header.u64(offset + 16)?;
        let area_size = header.u64(offset + 24)?;
        let area = self.read(area_offset, area_size.min(64 << 20) as usize)?;
        let (offset, size) = (area.u64(40)? as usize, area.u64(48)? as usize);
        // The text continues after the header when it reaches the end of the area.
        let first = area.tail(offset);
        let mut text = first[..first.len().min(size)].to_vec();
        if text.len() < size {
            text.extend_from_slice(area.at(512, size - text.len())?);
        }
        let text = String::from_utf8_lossy(&text).into_owned();
        let identifier = String::from_utf8_lossy(&header[..32]).into_owned();
        let group = parse_lvm(&text).into_iter().find_map(|(_, value)| match value {
            LvmValue::Section(section) => Some(section),
            _ => None,
        });
        let group = group.ok_or_else(|| invalid("missing volume group"))?;
        let extent_size = lvm_integer(&group, "extent_size").unwrap_or(0) * SECTOR_SIZE;
        let physical_volume = lvm_sections(&group, "physical_volumes").find(|(_, volume)| {
            lvm_value(volume, "id").is_some_and(|value| matches!(value, LvmValue::Text(text) if text.replace('-', "") == identifier))
        });
        let (physical_name, physical_volume) = physical_volume.ok_or_else(|| invalid("missing physical volume"))?;
        let data_offset = lvm_integer(physical_volume, "pe_start").unwrap_or(0) * SECTOR_SIZE;
        let mut volumes = Vec::new();
        for (index, (name, volume)) in lvm_sections(&group, "logical_volumes").enumerate() {
            let mut extents = Vec::new();
            for (_, segment) in volume.iter().filter(|(name, _)| name.starts_with("segment")) {
                let LvmValue::Section(segment) = segment else { continue };
                let stripes = match lvm_value(segment, "stripes") {
                    Some(LvmValue::List(values)) => values.as_slice(),
                    _ => &[],
                };
                let (Some(start), Some(count)) = (lvm_integer(segment, "start_extent"), lvm_integer(segment, "extent_count")) else {
                    continue;
                };
                match stripes {
                    [LvmValue::Text(name), LvmValue::Integer(extent)] if name == physical_name => extents.push(Extent {
                        offset: start * extent_size,
                        image_offset: data_offset + extent * extent_size,
                        size: count * extent_size,
                    }),
                    _ => extents.clear(),
                }
            }
            extents.sort_by_key(|extent| extent.offset);
            let path_spec = format!(
                "{{\"__type__\": \"PathSpec\", \"location\": \"/lvm{}\", \"parent\": {}, \"type_indicator\": \"LVM\", \"volume_index\": {}}}",
                index + 1, self.path_spec, index
            );
            match self.part(extents, format!("lvm{}", index + 1), path_spec).filter(|volume| volume.size > 0) {
                Some(volume) => volumes.push(volume),
                None => eprintln!("logical volume {} is not supported, only linear volumes on one disk are", name),
            }
        }
        Ok(volumes)
    }
}

enum LvmValue {
    Text(String),
    Integer(u64),
    List(Vec<LvmValue>),
    Section(Vec<(String, LvmValue)>),
}

fn lvm_value<'a>(section: &'a [(String, LvmValue)], name: &str) -> Option<&'a LvmValue> {
    section.iter().find(|(key, _)| key == name).map(|(_, value)| value)
}

fn lvm_integer(section: &[(String, LvmValue)], name: &str) -> Option<u64> {
    match lvm_value(section, name)? {
        LvmValue::Integer(value) => Some(*value),
        _ => None,
    }
}

type LvmSection = [(String, LvmValue)];

fn lvm_sections<'a>(section: &'a LvmSection, name: &str) -> impl Iterator<Item = (&'a str, &'a LvmSection)> {
    let sections = match lvm_value(section, name) {
        Some(LvmValue::Section(sections)) => sections.as_slice(),
        _ => &[],
    };
    sections.iter().filter_map(|(name, value)| match value {
        LvmValue::Section(section) => Some((name.as_str(), section.as_slice())),
        _ => None,
    })
}

/// Parses the metadata of a volume group.
fn parse_lvm(text: &str) -> Vec<(String, LvmValue)> {
    let mut tokens: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(character) = rest.chars().next() {
            let size = match character {
                '#' => break,
                '"' => rest[1..].find('"').map_or(rest.len(), |end| end + 2),
                '{' | '}' | '[' | ']' | '=' | ',' => 1,
                _ if character.is_whitespace() => {
                    rest = &rest[character.len_utf8()..];
                    continue;
                }
                _ => rest.find(|c: char| c.is_whitespace() || "{}[]=,\"#".contains(c)).unwrap_or(rest.len()),
            };
            tokens.push(rest[..size].to_owned());
            rest = &rest[size..];
        }
    }
    let mut tokens = tokens.into_iter();
    parse_lvm_section(&mut tokens, 0)
}

fn parse_lvm_section(tokens: &mut impl Iterator<Item = String>, depth: usize) -> Vec<(String, LvmValue)> {
    const MAXIMUM_DEPTH: usize = 16;
    let scalar = |token: String| match token.parse() {
        Ok(value) => LvmValue::Integer(value),
        Err(_) => LvmValue::Text(token.trim_matches('"').to_owned()),
    };
    let mut section = Vec::new();
    while let Some(name) = tokens.next().filter(|token| token != "}") {
        match tokens.next().as_deref() {
            Some("{") if depth < MAXIMUM_DEPTH => {
                section.push((name, LvmValue::Section(parse_lvm_section(tokens, depth + 1))));
            }
            Some("=") => {
                let value = match tokens.next() {
                    Some(token) if token == "[" => LvmValue::List(
                        tokens.by_ref().take_while(|token| token != "]").filter(|token| token != ",").map(scalar).collect(),
                    ),
                    Some(token) => scalar(token),
                    None => break,
                };
                section.push((name, value));
            }
            _ => break,
        }
    }
    section
}
