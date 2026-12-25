//! Decompression of files and of data embedded in other formats.

use crate::datetime::Dt;
use std::io::{self, Read};

pub struct Decompressed {
    pub data: Vec<u8>,
    pub size: u64,
    pub modification_time: Option<Dt>,
}

/// Protects against decompression bombs.
const MAXIMUM_SIZE: u64 = 4 << 30;

fn read_all(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(MAXIMUM_SIZE).read_to_end(&mut data)?;
    Ok(data)
}

/// Decompresses a gzip, bzip2 or xz file. Returns the dfVFS type indicator.
pub fn decompress_stream(data: &[u8]) -> Option<(&'static str, io::Result<Decompressed>)> {
    let wrap = |r: io::Result<Vec<u8>>| {
        r.map(|data| Decompressed { size: data.len() as u64, data, modification_time: None })
    };
    if data.starts_with(b"\x1f\x8b\x08") {
        let seconds = data.get(4..8).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let result = read_all(flate2::read::MultiGzDecoder::new(data)).map(|content| Decompressed {
            size: content.len() as u64,
            data: content,
            modification_time: seconds.filter(|s| *s != 0).map(Dt::posix),
        });
        Some(("GZIP", result))
    } else if data.starts_with(b"BZh") {
        Some(("BZIP2", wrap(read_all(bzip2_rs::DecoderReader::new(data)))))
    } else if data.starts_with(b"\xfd7zXZ\x00") {
        Some(("XZ", wrap(decompress_xz(data))))
    } else {
        None
    }
}

pub fn decompress_xz(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    lzma_rs::xz_decompress(&mut io::BufReader::new(data), &mut out)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{:?}", e)))?;
    Ok(out)
}

pub fn zlib(data: &[u8]) -> io::Result<Vec<u8>> {
    read_all(flate2::read::ZlibDecoder::new(data))
}

pub fn zstd(data: &[u8]) -> io::Result<Vec<u8>> {
    let decoder = ruzstd::StreamingDecoder::new(data);
    read_all(decoder.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?)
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

        let mut word = |position: &mut usize| {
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
