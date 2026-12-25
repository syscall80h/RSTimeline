//! Bounds checked access to binary data.

use std::fmt;

/// The data ended before the value that was read.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Truncated;

impl fmt::Display for Truncated {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("unexpected end of data")
    }
}
impl From<Truncated> for String {
    fn from(e: Truncated) -> String {
        e.to_string()
    }
}

type R<T> = Result<T, Truncated>;

macro_rules! integers {
    ($($name:ident $be:ident $t:ty),*) => {
        $(
            fn $name(&self, offset: usize) -> R<$t> {
                self.array(offset).map(<$t>::from_le_bytes)
            }
            fn $be(&self, offset: usize) -> R<$t> {
                self.array(offset).map(<$t>::from_be_bytes)
            }
        )*
    };
}

pub trait Bytes {
    fn array<const N: usize>(&self, offset: usize) -> R<[u8; N]>;
    /// Returns `size` bytes at `offset`.
    fn at(&self, offset: usize, size: usize) -> R<&[u8]>;
    /// Returns everything from `offset`, nothing when it is out of bounds.
    fn tail(&self, offset: usize) -> &[u8];
    integers!(u16 u16be u16, u32 u32be u32, u64 u64be u64, i16 i16be i16, i32 i32be i32, i64 i64be i64);

    fn f32(&self, offset: usize) -> R<f32> {
        self.array(offset).map(f32::from_le_bytes)
    }
    fn f64(&self, offset: usize) -> R<f64> {
        self.array(offset).map(f64::from_le_bytes)
    }

    fn byte(&self, offset: usize) -> R<u8> {
        self.array::<1>(offset).map(|a| a[0])
    }
}

impl Bytes for [u8] {
    #[inline]
    fn array<const N: usize>(&self, offset: usize) -> R<[u8; N]> {
        self.get(offset..).and_then(|d| d.get(..N)).map(|d| d.try_into().unwrap()).ok_or(Truncated)
    }
    #[inline]
    fn at(&self, offset: usize, size: usize) -> R<&[u8]> {
        self.get(offset..).and_then(|d| d.get(..size)).ok_or(Truncated)
    }
    fn tail(&self, offset: usize) -> &[u8] {
        self.get(offset..).unwrap_or(&[])
    }
}

/// Decodes all UTF-16 little-endian code units.
pub fn utf16(data: &[u8]) -> String {
    char::decode_utf16(data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// First of the characters that represent unpaired surrogates in paths.
pub const SURROGATES: u32 = 0x10f800;

/// Decodes a path up to the end-of-string character.
///
/// NTFS allows unpaired surrogates in names. These cannot be represented in
/// UTF-8 and are mapped to private use characters, starting at `SURROGATES`.
pub fn utf16_path(data: &[u8]) -> String {
    char::decode_utf16(data[..utf16_len(data)].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
        .map(|c| c.unwrap_or_else(|e| char::from_u32(SURROGATES + (e.unpaired_surrogate() as u32 - 0xd800)).unwrap()))
        .collect()
}

pub fn utf16be(data: &[u8]) -> String {
    char::decode_utf16(data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Size in bytes of a UTF-16 string up to the end-of-string character.
pub fn utf16_len(data: &[u8]) -> usize {
    data.chunks_exact(2).position(|c| c == [0, 0]).map_or(data.len() & !1, |i| i * 2)
}

/// Decodes a UTF-16 little-endian string up to the end-of-string character.
pub fn utf16z(data: &[u8]) -> String {
    utf16(&data[..utf16_len(data)])
}

/// Returns the bytes up to the end-of-string character.
pub fn until_nul(data: &[u8]) -> &[u8] {
    &data[..memchr::memchr(0, data).unwrap_or(data.len())]
}

/// Decodes UTF-8 where invalid bytes are escaped as "\xNN".
pub fn utf8_backslash(data: &[u8]) -> String {
    let mut text = String::with_capacity(data.len());
    for chunk in data.utf8_chunks() {
        text.push_str(chunk.valid());
        for byte in chunk.invalid() {
            text.push_str(&format!("\\x{:02x}", byte));
        }
    }
    text
}

/// Decodes a UTF-8 string up to the end-of-string character.
pub fn utf8z(data: &[u8]) -> String {
    String::from_utf8_lossy(until_nul(data)).into_owned()
}

/// Decodes a Windows code page 1252 string up to the end-of-string character.
pub fn cp1252z(data: &[u8]) -> String {
    cp1252(until_nul(data))
}

pub fn cp1252(data: &[u8]) -> String {
    encoding_rs::WINDOWS_1252.decode_without_bom_handling(data).0.into_owned()
}

/// Formats a little-endian GUID without braces.
pub fn guid(d: &[u8]) -> String {
    if d.len() < 16 {
        return String::new();
    }
    let be = [d[3], d[2], d[1], d[0], d[5], d[4], d[7], d[6], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]];
    guid_be(&be)
}

/// Formats a big-endian GUID without braces.
pub fn guid_be(d: &[u8]) -> String {
    let h = hex(d);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

/// Formats a Windows NT security identifier.
pub fn sid(d: &[u8]) -> Option<String> {
    let count = *d.get(1)? as usize;
    let authority = d.get(2..8)?.iter().fold(0u64, |a, b| a << 8 | *b as u64);
    let mut out = format!("S-{}-{}", d[0], authority);
    for sub in d.get(8..8 + count * 4)?.chunks_exact(4) {
        out.push('-');
        out.push_str(&u32::from_le_bytes(sub.try_into().unwrap()).to_string());
    }
    Some(out)
}

/// Formats an IPv6 address like Python: without a special notation for mapped IPv4 addresses.
pub fn ipv6(address: &[u8; 16]) -> String {
    let address = std::net::Ipv6Addr::from(*address);
    match address.segments() {
        [0, 0, 0, 0, 0, 0xffff, high, low] => format!("::ffff:{:x}:{:x}", high, low),
        _ => address.to_string(),
    }
}

/// Formats an IPv6 address without shortening it.
pub fn ipv6_full(address: &[u8; 16]) -> String {
    let groups = std::net::Ipv6Addr::from(*address).segments();
    groups.map(|group| format!("{:04x}", group)).join(":")
}

/// Decodes ASCII and escapes other bytes.
pub fn ascii(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for byte in data {
        match byte {
            0..=0x7f => out.push(*byte as char),
            _ => out.push_str(&format!("\\x{:02x}", byte)),
        }
    }
    out
}
