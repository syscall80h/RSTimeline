//! NTFS master file table entries.

use crate::bytes::{utf16z, Bytes};

pub const STANDARD_INFORMATION: u32 = 0x10;
pub const ATTRIBUTE_LIST: u32 = 0x20;
pub const FILE_NAME: u32 = 0x30;
pub const OBJECT_ID: u32 = 0x40;
pub const DATA: u32 = 0x80;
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
    pub is_resident: bool,
    /// Contents of a resident attribute.
    pub data: &'a [u8],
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
            attributes.push(Attribute { kind: d.u32(0)?, name, is_resident, data });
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
