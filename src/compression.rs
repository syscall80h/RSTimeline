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
