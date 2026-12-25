//! Decompression of files and of data embedded in other formats.

use crate::bytes::Bytes;
use crate::datetime::Dt;
use crate::vfs::Data;
use std::io::{self, Read, Write};

pub struct Decompressed {
    pub data: Data,
    pub modification_time: Option<Dt>,
}

/// Protects against decompression bombs.
const MAXIMUM_SIZE: u64 = 4 << 30;

fn read_all(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(MAXIMUM_SIZE).read_to_end(&mut data)?;
    Ok(data)
}

/// Size of data that is kept in memory instead of in a temporary file.
const MAXIMUM_MEMORY: usize = 256 << 20;

/// Keeps data in memory or, when it is large, in a memory mapped temporary file.
#[derive(Default)]
struct Buffer {
    memory: Vec<u8>,
    file: Option<io::BufWriter<std::fs::File>>,
}

impl Write for Buffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.file.is_none() && self.memory.len() + data.len() > MAXIMUM_MEMORY {
            let mut file = io::BufWriter::with_capacity(1 << 20, tempfile::tempfile()?);
            file.write_all(&std::mem::take(&mut self.memory))?;
            self.file = Some(file);
        }
        match &mut self.file {
            Some(file) => file.write_all(data)?,
            None => self.memory.extend_from_slice(data),
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Buffer {
    fn finish(self) -> io::Result<Data> {
        Ok(match self.file {
            // Other programs cannot change the unnamed temporary file.
            Some(file) => Data::Mapped(unsafe { memmap2::Mmap::map(&file.into_inner()?)? }),
            None => Data::Owned(self.memory),
        })
    }
}

/// Creates data of a known size, which is initialized with zeros.
pub fn build_data(size: u64, fill: impl FnOnce(&mut [u8]) -> io::Result<()>) -> io::Result<Data> {
    if size <= MAXIMUM_MEMORY as u64 {
        let mut data = vec![0; size as usize];
        fill(&mut data)?;
        return Ok(Data::Owned(data));
    }
    let file = tempfile::tempfile()?;
    file.set_len(size)?;
    // Other programs cannot change the unnamed temporary file.
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file)? };
    fill(&mut map)?;
    Ok(Data::Mapped(map.make_read_only()?))
}

/// Reads data of any size.
pub fn read_data(mut reader: impl Read) -> io::Result<Data> {
    let mut buffer = Buffer::default();
    io::copy(&mut reader, &mut buffer)?;
    buffer.finish()
}

/// Decompresses a gzip, bzip2 or xz file. Returns the dfVFS type indicator.
pub fn decompress_stream(data: &[u8]) -> Option<(&'static str, io::Result<Decompressed>)> {
    let wrap = |data: io::Result<Data>| Ok(Decompressed { data: data?, modification_time: None });
    if data.starts_with(b"\x1f\x8b\x08") {
        let seconds = data.get(4..8).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let result = read_data(flate2::read::MultiGzDecoder::new(data)).map(|data| Decompressed {
            data,
            modification_time: seconds.filter(|s| *s != 0).map(Dt::posix),
        });
        Some(("GZIP", result))
    } else if data.starts_with(b"BZh") {
        Some(("BZIP2", wrap(read_data(bzip2_rs::DecoderReader::new(data)))))
    } else if data.starts_with(b"\xfd7zXZ\x00") {
        Some(("XZ", wrap(read_xz(data))))
    } else {
        None
    }
}

fn read_xz(data: &[u8]) -> io::Result<Data> {
    let mut buffer = Buffer::default();
    lzma_rs::xz_decompress(&mut io::BufReader::new(data), &mut buffer)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{:?}", e)))?;
    buffer.finish()
}

pub fn decompress_xz(data: &[u8]) -> io::Result<Vec<u8>> {
    Ok(read_xz(data)?.to_vec())
}

pub fn zlib(data: &[u8]) -> io::Result<Vec<u8>> {
    read_all(flate2::read::ZlibDecoder::new(data))
}

pub fn bzip2(data: &[u8]) -> io::Result<Vec<u8>> {
    read_all(bzip2_rs::DecoderReader::new(data))
}

pub fn lzfse(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    lzfse_rust::decode_bytes(data, &mut out).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    Ok(out)
}

/// Decompresses LZVN data without the block header that is needed to decompress it as LZFSE.
fn lzvn(data: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut block = b"bvxn".to_vec();
    block.extend_from_slice(&(size as u32).to_le_bytes());
    block.extend_from_slice(&(data.len() as u32).to_le_bytes());
    block.extend_from_slice(data);
    block.extend_from_slice(b"bvx$");
    lzfse(&block)
}

/// Returns the compression method and size of a file from its com.apple.decmpfs attribute.
pub fn decmpfs_header(attribute: &[u8]) -> Option<(u32, u64)> {
    let header = attribute.get(..16).filter(|header| header.starts_with(b"fpmc"))?;
    Some((header.u32(4).ok()?, header.u64(8).ok()?))
}

/// Determines if the compressed data of a file is stored in its resource fork.
pub fn is_decmpfs_resource(method: u32) -> bool {
    matches!(method, 4 | 8 | 10 | 12)
}

/// Decompresses a file of macOS that is stored in the com.apple.decmpfs attribute or the resource fork.
pub fn decmpfs(attribute: &[u8], resource_fork: impl FnOnce() -> io::Result<Data>) -> io::Result<Data> {
    const BLOCK_SIZE: usize = 65536;
    let invalid = |error: String| io::Error::new(io::ErrorKind::InvalidData, error);
    let (method, size) = decmpfs_header(attribute).ok_or_else(|| invalid("invalid compressed data attribute".to_owned()))?;
    let decompress = |data: &[u8], out: &mut [u8]| -> io::Result<()> {
        // The first byte indicates data that is not compressed.
        let block = match (method, data.first()) {
            (3 | 4 | 11 | 12, Some(0xff)) | (7 | 8, Some(0x06)) | (9 | 10, Some(0xcc)) => data[1..].to_vec(),
            (3 | 4, _) => zlib(data)?,
            (7 | 8, _) => lzvn(data, out.len())?,
            (11 | 12, _) => lzfse(data)?,
            _ => return Err(invalid(format!("unsupported compression method: {}", method))),
        };
        out.copy_from_slice(block.at(0, out.len())?);
        Ok(())
    };
    if !is_decmpfs_resource(method) {
        return build_data(size, |out| decompress(&attribute[16..], out));
    }
    let fork = resource_fork()?;
    build_data(size, |out| {
        // The table has the offset and size of every block, or for newer methods the offsets including that of the end.
        let base = if method == 4 { fork.u32be(0)? as usize + 4 } else { 0 };
        for (index, block) in out.chunks_mut(BLOCK_SIZE).enumerate() {
            let (offset, block_size) = if method == 4 {
                (fork.u32(base + 4 + index * 8)? as usize, fork.u32(base + 8 + index * 8)? as usize)
            } else {
                let offset = fork.u32(index * 4)? as usize;
                (offset, (fork.u32(index * 4 + 4)? as usize).saturating_sub(offset))
            };
            decompress(fork.at(base + offset, block_size)?, block)?;
        }
        Ok(())
    })
}

pub fn zstd(data: &[u8]) -> io::Result<Vec<u8>> {
    let decoder = ruzstd::StreamingDecoder::new(data);
    read_all(decoder.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?)
}

/// Decompresses LZNT1 ([MS-XCA] 2.5) and returns the size of the data.
pub fn lznt1(data: &[u8], out: &mut [u8]) -> io::Result<usize> {
    use crate::bytes::Bytes;
    const CHUNK_SIZE: usize = 4096;
    let error = || io::Error::new(io::ErrorKind::InvalidData, "invalid LZNT1 data");
    let (mut position, mut size) = (0, 0);
    while size < out.len() {
        let Some(header) = data.u16(position).ok().filter(|header| *header != 0) else { break };
        let chunk = data.at(position + 2, (header & 0xfff) as usize + 1).map_err(|_| error())?;
        position += 2 + chunk.len();
        let start = size;
        if header >> 15 == 0 {
            let count = chunk.len().min(out.len() - size);
            out[size..size + count].copy_from_slice(&chunk[..count]);
            size = (start + CHUNK_SIZE).min(out.len());
            continue;
        }
        let end = (start + CHUNK_SIZE).min(out.len());
        let mut offset = 0;
        while offset < chunk.len() && size < end {
            let flags = chunk[offset];
            offset += 1;
            for bit in 0..8 {
                if offset >= chunk.len() || size >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out[size] = chunk[offset];
                    offset += 1;
                    size += 1;
                    continue;
                }
                let token = chunk.u16(offset).map_err(|_| error())? as usize;
                offset += 2;
                // The number of bits of the distance depends on the position in the chunk.
                let distance_bits = (size - start).max(1).next_power_of_two().trailing_zeros().max(4);
                let distance = (token >> (16 - distance_bits)) + 1;
                let count = (token & ((1 << (16 - distance_bits)) - 1)) + 3;
                if distance > size - start {
                    return Err(error());
                }
                for _ in 0..count.min(end - size) {
                    out[size] = out[size - distance];
                    size += 1;
                }
            }
        }
        // Every chunk but the last holds the same amount of data.
        size = end;
    }
    Ok(size)
}

/// Decompresses LZXPRESS with Huffman encoding ([MS-XCA] 2.1).
pub fn lzxpress_huffman(data: &[u8], size: usize) -> Option<Vec<u8>> {
    use crate::bytes::Bytes;
    const BLOCK_SIZE: usize = 65536;
    const MAXIMUM_BITS: usize = 15;

    let mut out: Vec<u8> = Vec::with_capacity(size.min(MAXIMUM_SIZE as usize));
    let mut table = vec![0u16; 1 << MAXIMUM_BITS];
    let mut position = 0;
    while out.len() < size {
        // Table of the symbols by prefix code; entries hold the symbol and its number of bits.
        let lengths = data.at(position, 256).ok()?;
        position += 256;
        let length = |symbol: usize| (lengths[symbol / 2] >> (symbol % 2 * 4) & 15) as usize;
        let mut filled = 0;
        for bits in 1..=MAXIMUM_BITS {
            for symbol in (0..512).filter(|s| length(*s) == bits) {
                let end = filled + (1 << (MAXIMUM_BITS - bits));
                table.get_mut(filled..end)?.fill((symbol << 4 | bits) as u16);
                filled = end;
            }
        }
        table[filled..].fill(0);

        let word = |position: &mut usize| {
            let value = data.u16(*position).unwrap_or(0) as u32;
            *position += 2;
            value
        };
        let mut bits = word(&mut position) << 16 | word(&mut position);
        let mut extra: i32 = 16;
        let block_end = (out.len() + BLOCK_SIZE).min(size);
        while out.len() < block_end {
            let entry = table[(bits >> (32 - MAXIMUM_BITS)) as usize];
            let used = (entry & 15) as i32;
            if used == 0 || position > data.len() + 4 {
                return None;
            }
            let symbol = (entry >> 4) as usize;
            bits <<= used;
            extra -= used;
            if extra < 0 {
                bits |= word(&mut position) << -extra;
                extra += 16;
            }
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            let mut count = symbol & 15;
            let offset_bits = (symbol >> 4 & 15) as i32;
            if count == 15 {
                count = data.byte(position).ok()? as usize;
                position += 1;
                if count == 255 {
                    count = data.u16(position).ok()? as usize;
                    position += 2;
                    if count == 0 {
                        count = data.u32(position).ok()? as usize;
                        position += 4;
                    }
                } else {
                    count += 15;
                }
            }
            count += 3;
            let low = if offset_bits == 0 { 0 } else { bits >> (32 - offset_bits) } as usize;
            let distance = (1 << offset_bits) + low;
            bits = bits.checked_shl(offset_bits as u32).unwrap_or(0);
            extra -= offset_bits;
            if extra < 0 {
                bits |= word(&mut position) << -extra;
                extra += 16;
            }
            if distance > out.len() {
                return None;
            }
            for _ in 0..count.min(size - out.len()) {
                out.push(out[out.len() - distance]);
            }
        }
    }
    Some(out)
}

/// Decompresses plain LZXPRESS ([MS-XCA] 2.3).
pub fn lzxpress(data: &[u8], size: usize) -> Option<Vec<u8>> {
    use crate::bytes::Bytes;
    let mut out: Vec<u8> = Vec::with_capacity(size.min(MAXIMUM_SIZE as usize));
    let mut position = 0;
    let mut half_byte = None;
    'flags: while position < data.len() {
        let flags = data.u32(position).ok()?;
        position += 4;
        for bit in (0..32).rev() {
            if out.len() >= size || position >= data.len() {
                break 'flags;
            }
            if flags >> bit & 1 == 0 {
                out.push(data[position]);
                position += 1;
                continue;
            }
            let token = data.u16(position).ok()? as usize;
            position += 2;
            let distance = (token >> 3) + 1;
            let mut count = token & 7;
            if count == 7 {
                count = match half_byte.take() {
                    Some(offset) => (data[offset] >> 4) as usize,
                    None => {
                        half_byte = Some(position);
                        position += 1;
                        (data.byte(position - 1).ok()? & 15) as usize
                    }
                };
                if count == 15 {
                    count = data.byte(position).ok()? as usize;
                    position += 1;
                    if count == 255 {
                        count = data.u16(position).ok()? as usize;
                        position += 2;
                        if count == 0 {
                            count = data.u32(position).ok()? as usize;
                            position += 4;
                        }
                        count = count.checked_sub(22)?;
                    }
                    count += 15;
                }
                count += 7;
            }
            count += 3;
            if distance > out.len() || out.len() + count > size {
                return None;
            }
            for _ in 0..count {
                out.push(out[out.len() - distance]);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompresses_decmpfs() {
        let attribute = |method: u8, size: u8, data: &[u8]| {
            [b"fpmc", &[method, 0, 0, 0, size, 0, 0, 0, 0, 0, 0, 0][..], data].concat()
        };
        let none = || Err(io::ErrorKind::NotFound.into());
        assert_eq!(&*decmpfs(&attribute(3, 4, b"\xfftest"), none).unwrap(), b"test");
        // Literal bytes and the end of the stream.
        assert_eq!(&*decmpfs(&attribute(7, 4, b"\xe4test\x06\0\0\0\0\0\0\0"), none).unwrap(), b"test");
        assert_eq!(&*decmpfs(&attribute(11, 4, b"bvx-\x04\0\0\0testbvx$"), none).unwrap(), b"test");
        // Two blocks in a resource fork.
        let blocks = || {
            let mut fork = vec![12, 0, 0, 0, 13, 0, 1, 0, 19, 0, 1, 0, 0xcc];
            fork.extend_from_slice(&[b'a'; 65536]);
            fork.extend_from_slice(b"\xcc--end");
            Ok(Data::Owned(fork))
        };
        let size = [5, 0, 1, 0, 0, 0, 0, 0];
        let data = decmpfs(&[&b"fpmc\x0a\0\0\0"[..], &size].concat(), blocks).unwrap();
        assert_eq!((data.len(), &data[65534..]), (65541, &b"aa--end"[..]));
    }

    #[test]
    fn decompresses_lznt1() {
        // The example of [MS-XCA] 3.3.
        let data = b"\x38\xb0\x88\x46\x23\x20\x00\x20\x47\x20\x41\x00\x10\xa2\x47\x01\xa0\x45\x20\x44\x00\x08\x45\x01\x50\x79\x00\xc0\x45\x20\x05\x24\x13\x88\x05\xb4\x02\x4a\x44\xef\x03\x58\x02\x8c\x09\x16\x01\x48\x45\x00\xbe\x00\x9e\x00\x04\x01\x18\x90\x00";
        let mut out = [0; 142];
        assert_eq!(lznt1(data, &mut out).unwrap(), 142);
        assert!(out.starts_with(b"F# F# G A A G F# E D D E F# F# E E F# F# G A A"));
    }
}
