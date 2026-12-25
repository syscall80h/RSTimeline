//! NTFS master file table entries.

use crate::bytes::{utf16z, Bytes};

pub const STANDARD_INFORMATION: u32 = 0x10;
pub const ATTRIBUTE_LIST: u32 = 0x20;
pub const FILE_NAME: u32 = 0x30;
pub const OBJECT_ID: u32 = 0x40;
pub const DATA: u32 = 0x80;
pub const INDEX_ROOT: u32 = 0x90;
pub const REPARSE_POINT: u32 = 0xc0;
const END_OF_ATTRIBUTES: u32 = 0xffff_ffff;

pub const ROOT_DIRECTORY: u64 = 5;
pub const NAMESPACE_DOS: u8 = 2;
pub const INDEX_MASK: u64 = 0xffff_ffff_ffff;

type Result<T> = std::result::Result<T, String>;

/// An MFT entry with the update sequence applied.
pub struct MftEntry {
    data: Vec<u8>,
    pub file_reference: u64,
    pub base_reference: u64,
    pub is_allocated: bool,
}

pub struct Attribute<'a> {
    pub kind: u32,
    pub name: String,
    /// Contents of a resident attribute.
    pub data: &'a [u8],
    pub non_resident: Option<NonResident<'a>>,
}

/// Location of the contents of an attribute outside of the MFT.
pub struct NonResident<'a> {
    pub first_cluster: u64,
    pub is_compressed: bool,
    /// Number of clusters that are compressed together.
    pub compression_unit: u64,
    pub size: u64,
    /// Size of the data that was written, the rest is zero.
    pub valid_size: u64,
    data_runs: &'a [u8],
}

/// Clusters of an attribute, that are sparse when they have no location.
pub struct DataRun {
    pub first_cluster: u64,
    pub count: u64,
    pub location: Option<u64>,
}

impl NonResident<'_> {
    pub fn data_runs(&self) -> Result<Vec<DataRun>> {
        let mut runs = Vec::new();
        let (mut offset, mut first_cluster, mut location) = (0, self.first_cluster, 0i64);
        while let Some(sizes) = self.data_runs.get(offset).copied().filter(|sizes| *sizes != 0) {
            let (count_size, location_size) = ((sizes & 15) as usize, (sizes >> 4) as usize);
            if count_size > 8 || location_size > 8 {
                return Err("invalid data run".into());
            }
            let mut value = [0; 8];
            value[..count_size].copy_from_slice(self.data_runs.at(offset + 1, count_size)?);
            let count = u64::from_le_bytes(value);
            let data = self.data_runs.at(offset + 1 + count_size, location_size)?;
            let is_negative = data.last().is_some_and(|byte| byte >> 7 != 0);
            let mut value = [if is_negative { 0xff } else { 0 }; 8];
            value[..location_size].copy_from_slice(data);
            location = location.wrapping_add(i64::from_le_bytes(value));
            runs.push(DataRun { first_cluster, count, location: (location_size > 0).then_some(location as u64) });
            first_cluster = first_cluster.checked_add(count).ok_or("invalid data run")?;
            offset += 1 + count_size + location_size;
        }
        Ok(runs)
    }
}

pub struct FileName {
    pub parent_reference: u64,
    pub creation_time: u64,
    pub modification_time: u64,
    pub entry_modification_time: u64,
    pub access_time: u64,
    pub flags: u32,
    pub namespace: u8,
    pub name: String,
}

impl MftEntry {
    /// Reads the entry with the given index, returns None if it is not in use.
    pub fn read(data: &[u8], index: u64) -> Result<Option<MftEntry>> {
        if data.at(0, 4)? != b"FILE" {
            return Ok(None);
        }
        let mut data = data.to_vec();
        let fixup_offset = data.u16(4)? as usize;
        let header_size = if fixup_offset > 42 { 48 } else { 42 };
        let attributes_offset = data.u16(20)? as usize;
        if fixup_offset < header_size || attributes_offset < header_size || fixup_offset > attributes_offset {
            return Err("invalid MFT entry header".into());
        }
        let number_of_fixups = data.u16(6)? as usize;
        let placeholder = data.u16(fixup_offset)?;
        for sector in 1..number_of_fixups {
            let end = sector * 512 - 2;
            let value = data.array::<2>(fixup_offset + sector * 2)?;
            if data.u16(end)? == placeholder {
                data[end..end + 2].copy_from_slice(&value);
            }
        }
        Ok(Some(MftEntry {
            file_reference: (data.u16(16)? as u64) << 48 | index,
            base_reference: data.u64(32)?,
            is_allocated: data.u16(22)? & 1 != 0,
            data,
        }))
    }

    pub fn attributes(&self) -> Result<Vec<Attribute<'_>>> {
        let mut attributes = Vec::with_capacity(8);
        let mut offset = self.data.u16(20)? as usize;
        while self.data.u32(offset)? != END_OF_ATTRIBUTES {
            let size = self.data.u32(offset + 4)? as usize;
            if size < 24 {
                return Err("invalid attribute size".into());
            }
            let d = self.data.at(offset, size)?;
            let is_resident = d[8] & 1 == 0;
            let name = match d[9] as usize {
                0 => String::new(),
                characters => utf16z(d.at(d.u16(10)? as usize, characters * 2)?),
            };
            let data = if is_resident { d.at(d.u16(20)? as usize, d.u32(16)? as usize)? } else { &[] };
            let non_resident = match is_resident {
                true => None,
                false => Some(NonResident {
                    first_cluster: d.u64(16)?,
                    is_compressed: d.u16(12)? & 0xff != 0 && d.u16(34)? != 0,
                    compression_unit: 1 << (d.u16(34)? & 15),
                    // Only the first part of an attribute has valid sizes.
                    size: if d.len() >= 64 { d.u64(48)? } else { 0 },
                    valid_size: if d.len() >= 64 { d.u64(56)? } else { 0 },
                    data_runs: d.tail(d.u16(32)? as usize),
                }),
            };
            attributes.push(Attribute { kind: d.u32(0)?, name, data, non_resident });
            offset += size;
        }
        Ok(attributes)
    }
}

impl FileName {
    pub fn read(d: &[u8]) -> Result<FileName> {
        Ok(FileName {
            parent_reference: d.u64(0)?,
            creation_time: d.u64(8)?,
            modification_time: d.u64(16)?,
            entry_modification_time: d.u64(24)?,
            access_time: d.u64(32)?,
            flags: d.u32(56)?,
            namespace: d.byte(65)?,
            name: utf16z(d.at(66, d.byte(64)? as usize * 2)?),
        })
    }
}

/// Reads the target of a symbolic link from the reparse point data.
pub fn symbolic_link_target(d: &[u8]) -> Option<String> {
    if d.u32(0).ok()? != 0xa000_000c {
        return None;
    }
    let size = d.u16(10).ok()? as usize;
    let name = d.at(20 + d.u16(8).ok()? as usize, size).ok()?;
    Some(utf16z(name)).filter(|_| size > 0)
}
