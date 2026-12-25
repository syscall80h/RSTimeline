//! Apple unified logs, consisting of a tracev3 file, the format strings and the time synchronization records.

mod decoders;

use std::collections::HashMap;
use std::rc::Rc;

use self::decoders::{decode_value, FormatString};
use crate::bytes::{guid_be, utf8z, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;
use crate::vfs::{Data, Entry};

const NAME: &str = "unified_logging";

const CHUNK_HEADER_SIZE: usize = 16;
const CHUNK_FIREHOSE: u32 = 0x6001;
const CHUNK_OVERSIZE: u32 = 0x6002;
const CHUNK_STATEDUMP: u32 = 0x6003;
const CHUNK_SIMPLEDUMP: u32 = 0x6004;
const CHUNK_CATALOG: u32 = 0x600b;
const CHUNK_CHUNK_SET: u32 = 0x600d;

const RECORD_ACTIVITY: u8 = 2;
const RECORD_TRACE: u8 = 3;
const RECORD_LOG: u8 = 4;
const RECORD_SIGNPOST: u8 = 6;
const RECORD_LOSS: u8 = 7;

/// String reference that has no format string, since the message is the value.
const DYNAMIC_STRING: u64 = 0x8000_0000;

type Parsed<T> = std::result::Result<T, String>;
type Uuid = [u8; 16];

fn format_uuid(uuid: &Uuid) -> String {
    guid_be(uuid).to_uppercase()
}

/// Identifier of an image as shown in events, which is "NONE" if there is no image.
fn image_identifier(uuid: Option<Uuid>) -> String {
    uuid.map_or_else(|| "NONE".to_owned(), |uuid| format_uuid(&uuid))
}

/// Returns the part of a range that is available.
fn clamp(data: &[u8], offset: Option<usize>, size: usize) -> &[u8] {
    let data = offset.and_then(|offset| data.get(offset..)).unwrap_or(&[]);
    &data[..size.min(data.len())]
}

/// File with the format strings of an executable, named after its identifier.
struct UuidText {
    data: Data,
    /// Offset of the string reference, size and offset of the data.
    entries: Vec<(u64, u64, usize)>,
    image_path: String,
}

impl UuidText {
    fn read(file: &Entry) -> Parsed<UuidText> {
        let data = file.read().map_err(|error| error.to_string())?;
        if !data.starts_with(b"\x99\x88wf") || data.u32(4)? != 2 || data.u32(8)? != 1 {
            return Err("unsupported uuidtext file".to_owned());
        }
        let count = data.u32(12)? as usize;
        let mut offset = 16 + count * 8;
        let mut entries = Vec::new();
        for index in 0..count {
            let (reference, size) = (data.u32(16 + index * 8)?, data.u32(20 + index * 8)?);
            entries.push((reference as u64, size as u64, offset));
            offset += size as usize;
        }
        let image_path = utf8z(data.tail(offset));
        Ok(UuidText { data, entries, image_path })
    }

    fn find_string(&self, reference: u64) -> Option<String> {
        let is_match = |entry: &&(u64, u64, usize)| reference >= entry.0 && reference - entry.0 <= entry.1;
        let (start, _, offset) = self.entries.iter().find(is_match)?;
        Some(utf8z(self.data.tail(offset + (reference - start) as usize)))
    }
}

struct SharedCacheRange {
    offset: u64,
    size: u64,
    data_offset: usize,
    text_offset: u64,
    text_size: u64,
    image: Uuid,
    path: String,
}

/// File with the format strings of the libraries in a dyld shared cache (DSC).
struct SharedCache {
    data: Data,
    ranges: Vec<SharedCacheRange>,
}

impl SharedCache {
    fn read(file: &Entry) -> Parsed<SharedCache> {
        let data = file.read().map_err(|error| error.to_string())?;
        let version = data.u16(4)?;
        if !data.starts_with(b"hcsd") || !matches!((version, data.u16(6)?), (1 | 2, 0)) {
            return Err("unsupported DSC file".to_owned());
        }
        let (range_size, uuid_size) = if version == 1 { (16, 28) } else { (24, 32) };
        let uuids_offset = 16 + data.u32(8)? as usize * range_size;
        let mut ranges = Vec::new();
        for position in (16..uuids_offset).step_by(range_size) {
            let (index, offset, data_offset, size) = if version == 1 {
                (data.u32(position)? as u64, data.u32(position + 4)? as u64, data.u32(position + 8)?, data.u32(position + 12)?)
            } else {
                (data.u64(position + 16)?, data.u64(position)?, data.u32(position + 8)?, data.u32(position + 12)?)
            };
            let uuid = data.at(uuids_offset + index as usize * uuid_size, uuid_size)?;
            let (text_offset, uuid) = if version == 1 { (uuid.u32(0)? as u64, &uuid[4..]) } else { (uuid.u64(0)?, &uuid[8..]) };
            ranges.push(SharedCacheRange {
                offset,
                size: size as u64,
                data_offset: data_offset as usize,
                text_offset,
                text_size: uuid.u32(0)? as u64,
                image: uuid.array(4)?,
                path: utf8z(data.tail(uuid.u32(20)? as usize)),
            });
        }
        Ok(SharedCache { data, ranges })
    }

    fn find_image(&self, reference: u64, is_dynamic: bool) -> Option<Image> {
        let is_match = |range: &&SharedCacheRange| {
            let (offset, size) = if is_dynamic { (range.text_offset, range.text_size) } else { (range.offset, range.size) };
            reference >= offset && reference - offset <= size
        };
        let range = self.ranges.iter().find(is_match)?;
        let text = match is_dynamic {
            true => "%s".to_owned(),
            false => utf8z(self.data.tail(range.data_offset + (reference - range.offset) as usize)),
        };
        Some(Image::new(range.image, Some(range.path.clone()), Some(text)))
    }
}

/// Executable or library that logged a message, and the format string of the message.
struct Image {
    identifier: Uuid,
    path: Option<String>,
    text: Option<String>,
    format: FormatString,
}

impl Image {
    fn new(identifier: Uuid, path: Option<String>, text: Option<String>) -> Image {
        let format = FormatString::parse(text.as_deref().unwrap_or(""));
        Image { identifier, path, text, format }
    }
}

struct Process {
    identifier: u32,
    main_uuid: Option<Uuid>,
    shared_cache_uuid: Option<Uuid>,
    /// Load address, size and identifier of the libraries.
    libraries: Vec<(u64, u32, Option<Uuid>)>,
    /// Identifier, sub system and category.
    sub_systems: Vec<(u16, String, String)>,
}

/// Processes by the 2 parts of their identifier.
type Processes = HashMap<(u64, u32), Process>;

fn read_catalog(data: &[u8]) -> Parsed<Processes> {
    const HEADER_SIZE: usize = 24;
    let strings = data.tail(HEADER_SIZE + data.u16(0)? as usize);
    let mut offset = HEADER_SIZE + data.u16(2)? as usize;
    let uuid = |index: i16| usize::try_from(index).ok().and_then(|index| data.array::<16>(HEADER_SIZE + index * 16).ok());
    let mut processes = Processes::new();
    for _ in 0..data.u16(4)? {
        let entry = data.tail(offset);
        let mut size = 40;
        let mut libraries = Vec::new();
        for _ in 0..entry.u32(32)? {
            let library = entry.at(size, 16)?;
            let address = (library.u16(14)? as u64) << 32 | library.u32(10)? as u64;
            libraries.push((address, library.u32(0)?, uuid(library.i16(8)?)));
            size += 16;
        }
        let count = entry.u32(size)?;
        size += 8;
        let mut sub_systems = Vec::new();
        for _ in 0..count {
            let entry = entry.at(size, 6)?;
            let text = |offset: u16| utf8z(strings.tail(offset as usize));
            sub_systems.push((entry.u16(0)?, text(entry.u16(2)?), text(entry.u16(4)?)));
            size += 6;
        }
        let process = Process {
            identifier: entry.u32(20)?,
            main_uuid: uuid(entry.i16(4)?),
            shared_cache_uuid: uuid(entry.i16(6)?),
            libraries,
            sub_systems,
        };
        processes.insert((entry.u64(8)?, entry.u32(16)?), process);
        offset += size.next_multiple_of(8);
    }
    Ok(processes)
}

/// Data items of a message that are stored separately, since they are too large.
struct Oversize {
    items: Vec<u8>,
    item_count: u8,
    values: Vec<u8>,
    private_values: Vec<u8>,
}

/// Returns the size of the data items at the start of the data.
fn data_items_size(data: &[u8], count: u8) -> Parsed<usize> {
    let mut size = 0;
    for _ in 0..count {
        size += 2 + data.byte(size + 1)? as usize;
    }
    Ok(size)
}

fn read_oversize(data: &[u8]) -> Parsed<((u64, u32, u32), Oversize)> {
    const HEADER_SIZE: usize = 34;
    let item_count = data.byte(33)?;
    let content = data.tail(HEADER_SIZE);
    let items_size = data_items_size(content, item_count)?;
    let values_end = items_size + data.u16(28)? as usize;
    let oversize = Oversize {
        items: content[..items_size].to_vec(),
        item_count,
        values: clamp(content, Some(items_size), data.u16(28)? as usize).to_vec(),
        private_values: clamp(content, Some(values_end), data.u16(30)? as usize).to_vec(),
    };
    Ok(((data.u64(0)?, data.u32(8)?, data.u32(24)?), oversize))
}

/// Reads the values of the data items, where private values without data are `None`.
fn read_values<'a>(
    mut items: &'a [u8],
    count: u8,
    values: &'a [u8],
    private_values: &'a [u8],
    private_offset: i64,
) -> Parsed<Vec<Option<&'a [u8]>>> {
    let mut result = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (value_type, size) = (items.byte(0)?, items.byte(1)? as usize);
        let item = items.at(2, size)?;
        items = &items[2 + size..];
        let value = match value_type {
            0 | 2 => item,
            // The precision of the next value.
            0x10 | 0x12 => continue,
            0x20 | 0x22 | 0x30 | 0x32 | 0x40 | 0x42 | 0xf2 => clamp(values, Some(item.u16(0)? as usize), item.u16(2)? as usize),
            0x21 | 0x41 => {
                let offset = usize::try_from(private_offset + item.u16(0)? as i64).ok();
                clamp(private_values, offset, item.u16(2)? as usize)
            }
            0x01 | 0x25 | 0x31 | 0x35 | 0x45 | 0x72 => &[],
            _ => return Err(format!("unsupported data item value type: 0x{:02x}", value_type)),
        };
        let is_private = matches!(value_type, 0x01 | 0x21 | 0x25 | 0x31 | 0x35 | 0x41 | 0x45);
        result.push(Some(value).filter(|value| !is_private || !value.is_empty()));
    }
    Ok(result)
}

/// Values of a tracepoint of which the presence depends on its flags.
#[derive(Default)]
struct Tracepoint {
    activity_identifier: u64,
    private_offset: Option<u16>,
    load_address: u64,
    large_offset: u16,
    shared_cache_offset: u16,
    uuidtext_identifier: Option<Uuid>,
    sub_system: Option<u16>,
    signpost_identifier: Option<u64>,
    ttl: u8,
    data_reference: u8,
    name_reference: u64,
    item_count: u8,
    /// Size of the values that precede the data items.
    size: usize,
}

impl Tracepoint {
    fn read(record_type: u8, log_type: u8, flags: u16, data: &[u8]) -> Parsed<Tracepoint> {
        let supported_flags = match record_type {
            RECORD_ACTIVITY => 0x033f,
            RECORD_TRACE => 0x0002,
            RECORD_LOG => 0x1f2f,
            _ => 0x8f2f,
        };
        if flags & !supported_flags != 0 {
            return Err(format!("unsupported tracepoint flags: 0x{:04x}", flags));
        }
        let mut offset = 0;
        // Reads an integer if it is present.
        let mut read = |is_present: bool, size: usize| -> Parsed<Option<u64>> {
            if !is_present {
                return Ok(None);
            }
            let value = data.at(offset, size)?;
            offset += size;
            Ok(Some(value.iter().rev().fold(0, |value, byte| value << 8 | *byte as u64)))
        };
        let has = |flag: u16| flags & flag != 0;
        let strings_type = flags & 0xe;
        let is_activity = record_type == RECORD_ACTIVITY;
        let is_signpost = record_type == RECORD_SIGNPOST;

        let mut values = Tracepoint { activity_identifier: read(has(1), 8)?.unwrap_or(0), ..Tracepoint::default() };
        if is_activity {
            read(has(0x10), 8)?;
            read(has(0x200), 8)?;
            values.activity_identifier = read(log_type != 3, 8)?.unwrap_or(0);
        } else {
            values.private_offset = read(has(0x100), 4)?.map(|range| range as u16);
        }
        values.load_address = read(true, 4)?.unwrap_or(0);
        values.large_offset = read(has(0x20), 2)?.unwrap_or(0) as u16;
        values.load_address |= read(strings_type == 8, 2)?.unwrap_or(0) << 32;
        let identifier = (read(strings_type == 10, 8)?, read(strings_type == 10, 8)?);
        if let (Some(first), Some(second)) = identifier {
            values.uuidtext_identifier = Some((first as u128 | (second as u128) << 64).to_le_bytes());
        }
        values.shared_cache_offset = read(strings_type == 12, 2)?.unwrap_or(0) as u16;
        if matches!(record_type, RECORD_LOG | RECORD_SIGNPOST) {
            values.sub_system = read(has(0x200), 2)?.map(|value| value as u16);
            values.signpost_identifier = read(is_signpost, 8)?;
            values.ttl = read(has(0x400), 1)?.unwrap_or(0) as u8;
            values.data_reference = read(has(0x800), 1)?.unwrap_or(0) as u8;
            values.name_reference = read(is_signpost && has(0x8000), 4)?.unwrap_or(0);
            values.name_reference |= read(is_signpost && flags & 0x8020 == 0x8020, 2)?.unwrap_or(0) << 32;
            read(true, 1)?;
            values.item_count = read(true, 1)?.unwrap_or(0) as u8;
        }
        values.size = offset;
        Ok(values)
    }

    /// Returns the reference of the format string and if it is dynamic.
    fn string_reference(&self, reference: u32) -> (u64, bool) {
        let upper = if self.shared_cache_offset != 0 { self.shared_cache_offset } else { self.large_offset };
        (reference as u64 & !DYNAMIC_STRING | (upper as u64) << 31, reference as u64 & DYNAMIC_STRING != 0)
    }

    /// Returns the reference of the name of a signpost and if it is dynamic.
    fn name_reference(&self) -> (u64, bool) {
        let lower = self.name_reference & 0xffff_ffff;
        (lower & !DYNAMIC_STRING | self.name_reference >> 32 << 31, lower & DYNAMIC_STRING != 0)
    }
}

/// Reads the values of a trace, which are followed by their sizes and number.
fn read_trace_values(data: &[u8]) -> Parsed<Vec<Option<&[u8]>>> {
    let count = data.last().copied().unwrap_or(0) as usize;
    let sizes_offset = data.len().checked_sub(count + 1).ok_or("invalid number of trace values")?;
    let mut offset = 0;
    let mut values = Vec::with_capacity(count);
    for size in &data[sizes_offset..data.len() - 1] {
        if !matches!(size, 4 | 8) {
            return Err(format!("unsupported trace value size: {}", size));
        }
        values.push(Some(clamp(data, Some(offset), *size as usize)));
        offset += *size as usize;
    }
    Ok(values)
}

struct TimeSync {
    boot_time: i64,
    timebase: f64,
    /// Kernel time and timestamp of the records, in the order of the file.
    records: Vec<(u64, i64)>,
}

/// Reads the time synchronization records of a boot.
fn read_timesync(directory: &Entry, boot_identifier: &Uuid) -> Parsed<Option<TimeSync>> {
    let mut files = directory.fs.clone().list(&directory.path).map_err(|error| error.to_string())?;
    files.retain(|file| file.name().to_lowercase().ends_with(".timesync"));
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut timesync: Option<TimeSync> = None;
    for file in files {
        let data = file.read().map_err(|error| error.to_string())?;
        let mut offset = 0;
        while offset < data.len() {
            match (data.at(offset, 2)?, &mut timesync) {
                (b"\xb0\xbb", Some(_)) => return Ok(timesync),
                (b"\xb0\xbb", None) if data.array::<16>(offset + 8)? == *boot_identifier => {
                    timesync = Some(TimeSync {
                        boot_time: data.i64(offset + 32)?,
                        timebase: data.u32(offset + 24)? as f64 / data.u32(offset + 28)? as f64,
                        records: Vec::new(),
                    });
                }
                (b"\xb0\xbb", None) | (b"Ts", None) => {}
                (b"Ts", Some(timesync)) => timesync.records.push((data.u64(offset + 8)?, data.i64(offset + 16)?)),
                _ => return Err(format!("unsupported timesync record at offset: 0x{:08x}", offset)),
            }
            offset += (data.u16(offset + 2)? as usize).max(4);
        }
        if timesync.is_some() {
            break;
        }
    }
    Ok(timesync)
}

struct Log<'a> {
    ctx: &'a Ctx<'a>,
    boot_identifier: String,
    header_time: i64,
    header_timebase: f64,
    timesync: Option<TimeSync>,
    /// Records of the time synchronization, the last first.
    sync_records: Vec<(u64, i64)>,
    /// Directory with the format strings.
    strings_path: Option<Entry>,
    uuidtexts: HashMap<Uuid, Option<Rc<UuidText>>>,
    shared_caches: HashMap<Uuid, Option<Rc<SharedCache>>>,
    images: HashMap<(Uuid, u64, bool, bool), Rc<Image>>,
    processes: Processes,
    oversize: HashMap<(u64, u32, u32), Oversize>,
}

impl Log<'_> {
    fn time(&self, continuous_time: u64) -> Dt {
        let (start, timestamp, timebase) = match &self.timesync {
            Some(timesync) => {
                let record = self.sync_records.iter().find(|(kernel_time, _)| continuous_time >= *kernel_time);
                let (start, timestamp) = record.copied().unwrap_or((0, timesync.boot_time));
                (start, timestamp, timesync.timebase)
            }
            None => (0, self.header_time, self.header_timebase),
        };
        Dt::posix_ns(timestamp as i128 + ((continuous_time - start) as f64 * timebase) as i128)
    }

    fn new_event(&self, event_type: Option<&'static str>, message: String, time: Dt) -> EventData {
        EventData::new("macos:unified_logging:event")
            .with("activity_identifier", 0)
            .with("boot_identifier", self.boot_identifier.clone())
            .with("event_message", message)
            .with("event_type", event_type)
            .with("recorded_time", time)
    }

    fn open<T>(&self, path: &str, read: impl Fn(&Entry) -> Parsed<T>) -> Option<Rc<T>> {
        let directory = self.strings_path.as_ref()?;
        let separator = directory.fs.separator();
        let path = format!("{}{}{}", directory.path, separator, path.replace('/', &separator.to_string()));
        let file = directory.fs.clone().lookup(&path)?;
        match read(&file) {
            Ok(file) => Some(Rc::new(file)),
            Err(error) => {
                self.ctx.warn(NAME, format_args!("unable to read: {} with error: {}", path, error));
                None
            }
        }
    }

    fn uuidtext(&mut self, uuid: Uuid) -> Option<Rc<UuidText>> {
        if !self.uuidtexts.contains_key(&uuid) {
            let name = crate::bytes::hex(&uuid).to_uppercase();
            let file = self.open(&format!("{}/{}", &name[..2], &name[2..]), UuidText::read);
            self.uuidtexts.insert(uuid, file);
        }
        self.uuidtexts[&uuid].clone()
    }

    fn shared_cache(&mut self, uuid: Uuid) -> Option<Rc<SharedCache>> {
        if !self.shared_caches.contains_key(&uuid) {
            let file = self.open(&format!("dsc/{}", crate::bytes::hex(&uuid).to_uppercase()), SharedCache::read);
            self.shared_caches.insert(uuid, file);
        }
        self.shared_caches[&uuid].clone()
    }

    /// Finds the image and format string of a message.
    fn image(
        &mut self,
        process: (u64, u32),
        flags: u16,
        tracepoint: &Tracepoint,
        (reference, is_dynamic): (u64, bool),
    ) -> Parsed<Option<Rc<Image>>> {
        let process = &self.processes[&process];
        let strings_type = flags & 0xe;
        let uuid = match strings_type {
            2 => process.main_uuid,
            4 | 12 => process.shared_cache_uuid,
            8 => {
                let address = tracepoint.load_address;
                let is_match = |library: &&(u64, u32, Option<Uuid>)| {
                    address >> 32 == library.0 >> 32 && address >= library.0 && address - library.0 <= library.1 as u64
                };
                match process.libraries.iter().find(is_match) {
                    Some(library) => library.2,
                    None => return Ok(None),
                }
            }
            10 => tracepoint.uuidtext_identifier,
            _ => return Err(format!("unsupported strings file type: {}", strings_type)),
        };
        let uuid = uuid.ok_or("missing strings file identifier")?;
        let is_shared_cache = matches!(strings_type, 4 | 12);
        // The message is not from the shared cache if the offsets differ.
        let is_other = tracepoint.large_offset != 0
            && tracepoint.shared_cache_offset != 0
            && tracepoint.large_offset != tracepoint.shared_cache_offset >> 1;
        let key = (uuid, reference, is_dynamic, is_other);
        if let Some(image) = self.images.get(&key) {
            return Ok(Some(image.clone()));
        }
        let mut image = if is_shared_cache {
            let image = self.shared_cache(uuid).and_then(|file| file.find_image(reference, is_dynamic));
            image.unwrap_or_else(|| Image::new(uuid, None, None))
        } else {
            match self.uuidtext(uuid) {
                Some(file) => {
                    let text = if is_dynamic { Some("%s".to_owned()) } else { file.find_string(reference) };
                    Image::new(uuid, Some(file.image_path.clone()), text)
                }
                None => Image::new(uuid, None, None),
            }
        };
        if is_shared_cache && is_other {
            image.identifier = uuid;
            image.path = Some(String::new());
        }
        let image = Rc::new(image);
        self.images.insert(key, image.clone());
        Ok(Some(image))
    }

    fn set_process(&mut self, event: &mut EventData, process: (u64, u32)) -> Parsed<()> {
        let process = self.processes.get(&process).ok_or("missing process information entry")?;
        let (identifier, main_uuid) = (process.identifier, process.main_uuid);
        let file = main_uuid.and_then(|uuid| self.uuidtext(uuid));
        event
            .set("process_identifier", identifier)
            .set("process_image_identifier", image_identifier(main_uuid.filter(|_| file.is_some())))
            .set("process_image_path", file.map(|file| file.image_path.clone()));
        Ok(())
    }

    fn read_firehose(&mut self, data: &[u8]) -> Parsed<()> {
        const HEADER_SIZE: usize = 32;
        const TRACEPOINT_SIZE: usize = 24;
        let process = (data.u64(0)?, data.u32(8)?);
        if !self.processes.contains_key(&process) {
            return Err(format!("missing process information entry: {}@{}", process.0, process.1));
        }
        let private_start = data.u16(18)? & 0xfff;
        let private_size = if private_start == 0 { 0 } else { 0x1000 - private_start as usize };
        let private_data = &data[data.len().saturating_sub(private_size)..];
        let base_time = data.u64(24)?;
        let end = data.u16(16)? as usize;
        let mut offset = HEADER_SIZE;
        while offset < end {
            let header = data.at(offset, TRACEPOINT_SIZE)?;
            let size = header.u16(22)? as usize;
            let content = data.at(offset + TRACEPOINT_SIZE, size)?;
            if header[0] != 0 {
                if let Err(error) = self.read_tracepoint(process, header, content, base_time, private_data, private_start) {
                    self.ctx.warn(NAME, format_args!("unable to parse tracepoint with error: {}", error));
                }
            }
            offset += (TRACEPOINT_SIZE + size).next_multiple_of(8);
        }
        Ok(())
    }

    fn read_tracepoint(
        &mut self,
        process: (u64, u32),
        header: &[u8],
        data: &[u8],
        base_time: u64,
        private_data: &[u8],
        private_start: u16,
    ) -> Parsed<()> {
        let (record_type, log_type, flags) = (header[0], header[1], header.u16(2)?);
        let time = base_time + ((header.u16(20)? as u64) << 32 | header.u32(16)? as u64);
        let event_type = match (record_type, log_type) {
            (RECORD_ACTIVITY, 1) => "activityCreateEvent",
            (RECORD_ACTIVITY, 3) => "userActionEvent",
            (RECORD_TRACE, 0) => "traceEvent",
            (RECORD_LOG, 0 | 1 | 2 | 16 | 17) => "logEvent",
            (RECORD_SIGNPOST, 64..=66 | 128..=130 | 192..=194) => "signpostEvent",
            (RECORD_LOSS, 0) => "lossEvent",
            _ => return Err(format!("unsupported record type: {} and log type: {}", record_type, log_type)),
        };
        let mut event = self.new_event(Some(event_type), String::new(), self.time(time));
        event.set("thread_identifier", header.u64(8)?);
        if record_type == RECORD_LOSS {
            let message = format!(
                "lost >={} unreliable messages from {}-{} (Mach continuous exact start-approx. end)",
                data.u64(16)?,
                data.u64(0)?,
                data.u64(8)?
            );
            self.set_process(&mut event, process)?;
            // The process of a loss is only known by its image.
            event.set("process_identifier", None::<u32>).set("process_image_path", None::<String>);
            event.set("event_message", message).set("sender_image_identifier", image_identifier(None));
            self.ctx.emit(NAME, event);
            return Ok(());
        }

        let tracepoint = Tracepoint::read(record_type, log_type, flags, data)?;
        let values = &data[tracepoint.size..];
        let image = self.image(process, flags, &tracepoint, tracepoint.string_reference(header.u32(4)?))?;
        let message = match &image {
            None => "<compose failure [missing precomposed log]>".to_owned(),
            Some(image) => {
                let key = (process.0, process.1, tracepoint.data_reference as u32);
                let oversize = Some(&self.oversize).filter(|_| tracepoint.data_reference != 0).map(|chunks| chunks.get(&key));
                let private_offset = |start: u16| start as i64 - private_start as i64;
                let private_offset = tracepoint.private_offset.map_or(0, private_offset);
                let values = match oversize {
                    _ if record_type == RECORD_TRACE => read_trace_values(values)?,
                    Some(Some(chunk)) => {
                        read_values(&chunk.items, chunk.item_count, &chunk.values, &chunk.private_values, private_offset)?
                    }
                    Some(None) => Vec::new(),
                    None => {
                        let items_size = data_items_size(values, tracepoint.item_count)?;
                        let (items, values) = values.split_at_checked(items_size).ok_or("invalid size of data items")?;
                        read_values(items, tracepoint.item_count, values, private_data, private_offset)?
                    }
                };
                image.format.format(values)
            }
        };
        self.set_process(&mut event, process)?;
        event
            .set("activity_identifier", tracepoint.activity_identifier & (u64::MAX >> 1))
            .set("event_message", message)
            .set("sender_image_identifier", image_identifier(image.as_ref().map(|image| image.identifier)))
            .set("sender_image_path", image.as_ref().and_then(|image| image.path.clone()))
            .set("ttl", tracepoint.ttl);
        let sub_systems = &self.processes[&process].sub_systems;
        if let Some(entry) = sub_systems.iter().rfind(|entry| Some(entry.0) == tracepoint.sub_system) {
            event.set("subsystem", entry.1.clone()).set("category", entry.2.clone());
        }
        if record_type == RECORD_SIGNPOST {
            event.set("signpost_identifier", tracepoint.signpost_identifier);
            let reference = tracepoint.name_reference();
            if reference.0 != 0 {
                let image = self.image(process, flags, &tracepoint, reference)?;
                event.set("signpost_name", image.and_then(|image| image.text.clone()));
            }
        } else {
            event.set("message_type", message_type(log_type));
        }
        self.ctx.emit(NAME, event);
        Ok(())
    }

    fn read_simple_dump(&mut self, data: &[u8]) -> Parsed<()> {
        const HEADER_SIZE: usize = 84;
        let sub_system_size = data.u32(76)? as usize;
        let text = |offset, size| Ok::<_, String>(utf8z(data.at(offset, size)?));
        let message = text(HEADER_SIZE + sub_system_size, data.u32(80)? as usize)?;
        let mut event = self.new_event(Some("logEvent"), message, self.time(data.u64(16)?));
        self.set_process(&mut event, (data.u64(0)?, data.u32(8)?))?;
        event
            .set("message_type", message_type(data.byte(13)?))
            .set("sender_image_identifier", image_identifier(Some(data.array(40)?)))
            .set("subsystem", text(HEADER_SIZE, sub_system_size)?)
            .set("thread_identifier", data.u64(24)?);
        self.ctx.emit(NAME, event);
        Ok(())
    }

    fn read_state_dump(&mut self, data: &[u8]) -> Parsed<()> {
        const HEADER_SIZE: usize = 248;
        let header = data.at(0, HEADER_SIZE)?;
        let mut message = String::new();
        if header.u32(48)? == 3 {
            let decoder = format!("{}:{}", utf8z(&header[56..120]), utf8z(&header[120..184]));
            let value = decode_value(&decoder, data.at(HEADER_SIZE, header.u32(52)? as usize)?);
            message = format!("{}\n{}", utf8z(&header[184..248]), value);
        }
        let mut event = self.new_event(Some("stateEvent"), message, self.time(header.u64(16)?));
        self.set_process(&mut event, (header.u64(0)?, header.u32(8)?))?;
        event
            .set("activity_identifier", header.u64(24)? & (u64::MAX >> 1))
            .set("sender_image_identifier", image_identifier(Some(header.array(32)?)));
        self.ctx.emit(NAME, event);
        Ok(())
    }

    fn read_chunk_set(&mut self, data: &[u8]) -> Parsed<()> {
        let size = data.u32(4)? as usize;
        let content: std::borrow::Cow<[u8]> = match data.at(0, 4)? {
            b"bv41" => {
                let compressed = data.at(12, data.u32(8)? as usize)?;
                if size / 256 > compressed.len() {
                    return Err("invalid uncompressed size".to_owned());
                }
                lz4_flex::block::decompress(compressed, size).map_err(|error| error.to_string())?.into()
            }
            b"bv4-" => data.at(8, size)?.into(),
            _ => return Err("unsupported LZ4 block signature".to_owned()),
        };
        self.read_chunks(&content);
        Ok(())
    }

    /// Reads a sequence of chunks, where a chunk that is not supported is skipped.
    fn read_chunks(&mut self, data: &[u8]) {
        let mut offset = 0;
        while offset < data.len() {
            let (Ok(tag), Ok(size)) = (data.u32(offset), data.u64(offset + 8)) else { break };
            let Ok(chunk) = data.at(offset + CHUNK_HEADER_SIZE, size as usize) else {
                self.ctx.warn(NAME, format_args!("chunk: 0x{:04x} exceeds the size of the file", tag));
                break;
            };
            let result = match tag {
                CHUNK_CATALOG => read_catalog(chunk).map(|processes| self.processes = processes),
                CHUNK_CHUNK_SET => self.read_chunk_set(chunk),
                CHUNK_FIREHOSE => self.read_firehose(chunk),
                CHUNK_OVERSIZE => read_oversize(chunk).map(|(key, chunk)| drop(self.oversize.insert(key, chunk))),
                CHUNK_STATEDUMP => self.read_state_dump(chunk),
                CHUNK_SIMPLEDUMP => self.read_simple_dump(chunk),
                _ => Ok(()),
            };
            if let Err(error) = result {
                self.ctx.warn(NAME, format_args!("unable to parse chunk: 0x{:04x} with error: {}", tag, error));
            }
            offset += (CHUNK_HEADER_SIZE + chunk.len()).next_multiple_of(8);
        }
    }

    fn emit_timesync(&self) {
        let Some(timesync) = &self.timesync else { return };
        let emit = |message: String, time: i64| {
            let mut event = self.new_event(Some("timesyncEvent"), message, Dt::posix_ns(time));
            event
                .set("process_image_identifier", image_identifier(None))
                .set("sender_image_identifier", image_identifier(None))
                .set("thread_identifier", 0);
            self.ctx.emit(NAME, event);
        };
        emit(format!("=== system boot: {}", self.boot_identifier), timesync.boot_time);
        for (_, time) in &timesync.records {
            emit("=== system wallclock time adjusted".to_owned(), *time);
        }
    }
}

fn message_type(log_type: u8) -> Option<&'static str> {
    Some(match log_type {
        0 => "Default",
        1 => "Info",
        2 => "Debug",
        3 => "Useraction",
        16 => "Error",
        17 => "Fault",
        64 => "Thread Signpost Event",
        65 => "Thread Signpost Start",
        66 => "Thread Signpost End",
        128 => "Process Signpost Event",
        129 => "Process Signpost Start",
        130 => "Process Signpost End",
        192 => "System Signpost Event",
        193 => "System Signpost Start",
        194 => "System Signpost End",
        _ => return None,
    })
}

/// Finds the directories with the format strings and the time synchronization records.
fn find_directories(file: &Entry) -> (Option<Entry>, Option<Entry>) {
    let separator = file.fs.separator();
    let lookup = |parent: &str, name: &str| file.fs.clone().lookup(&format!("{}{}{}", parent, separator, name));
    let parents = std::iter::successors(Some(file.parent()), |path| path.rsplit_once(separator).map(|(parent, _)| parent));
    let parents: Vec<&str> = parents.take(3).collect();
    // A log archive contains all files.
    if let Some(archive) = parents.iter().find(|path| path.to_lowercase().ends_with(".logarchive")) {
        let strings = lookup(archive, "dsc").and_then(|_| file.fs.clone().lookup(archive));
        return (strings, lookup(archive, "timesync"));
    }
    // Otherwise the files are in "/private/var/db/diagnostics" and "/private/var/db/uuidtext".
    let strings = parents.get(2).and_then(|parent| lookup(parent, "uuidtext"));
    (strings, parents.get(1).and_then(|parent| lookup(parent, "timesync")))
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const HEADER_CHUNK_SIZE: usize = 0xd0;
    let header = ctx.data.at(CHUNK_HEADER_SIZE, HEADER_CHUNK_SIZE).map_err(|_| Error::WrongParser)?;
    if header.u32(36)? & 1 == 0 {
        return Err(Error::WrongParser);
    }
    let boot_identifier: Uuid = header.array(128)?;
    let (strings_path, timesync_path) = find_directories(ctx.entry);
    let timesync = timesync_path.map_or(Ok(None), |directory| read_timesync(&directory, &boot_identifier));
    let timesync = timesync.unwrap_or_else(|error| {
        ctx.warn(NAME, format_args!("unable to read time synchronization records with error: {}", error));
        None
    });
    let mut sync_records = timesync.as_ref().map_or_else(Vec::new, |timesync| timesync.records.clone());
    sync_records.sort_by_key(|(kernel_time, _)| std::cmp::Reverse(*kernel_time));
    let mut log = Log {
        ctx,
        boot_identifier: format_uuid(&boot_identifier),
        header_time: header.i32(16)? as i64 * 1_000_000_000,
        header_timebase: header.u32(0)? as f64 / header.u32(4)? as f64,
        timesync,
        sync_records,
        strings_path,
        uuidtexts: HashMap::new(),
        shared_caches: HashMap::new(),
        images: HashMap::new(),
        processes: Processes::new(),
        oversize: HashMap::new(),
    };
    log.emit_timesync();
    log.read_chunks(ctx.data.tail(CHUNK_HEADER_SIZE + HEADER_CHUNK_SIZE));
    Ok(())
}
