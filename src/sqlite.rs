//! SQLite helpers.

use rusqlite::{Connection, DatabaseName};

use crate::bytes::Bytes;

/// Opens a database held in memory.
///
/// The write-ahead logging flags in the header are cleared since a database
/// without a file cannot use a WAL.
pub fn open_bytes(data: &[u8]) -> rusqlite::Result<Connection> {
    let mut connection = Connection::open_in_memory()?;
    let size = data.len();
    // The buffer is owned by SQLite and freed when the connection is closed.
    let owned = unsafe {
        let memory = rusqlite::ffi::sqlite3_malloc64(size as u64) as *mut u8;
        let memory = std::ptr::NonNull::new(memory).ok_or(rusqlite::Error::InvalidQuery)?;
        std::ptr::copy_nonoverlapping(data.as_ptr(), memory.as_ptr(), size);
        if size > 19 {
            for i in [18, 19] {
                if *memory.as_ptr().add(i) == 2 {
                    *memory.as_ptr().add(i) = 1;
                }
            }
        }
        rusqlite::serialize::OwnedData::from_raw_nonnull(memory, size)
    };
    connection.deserialize(DatabaseName::Main, owned, false)?;
    Ok(connection)
}

/// Applies the committed transactions of a write-ahead log to a database.
pub fn apply_wal(database: &[u8], wal: &[u8]) -> Option<Vec<u8>> {
    const HEADER_SIZE: usize = 32;
    const FRAME_HEADER_SIZE: usize = 24;

    let header = wal.at(0, HEADER_SIZE).ok()?;
    let is_big_endian = match header.u32be(0).ok()? {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return None,
    };
    let page_size = header.u32be(8).ok()? as usize;
    if page_size < 512 || !page_size.is_power_of_two() {
        return None;
    }
    let checksum = |data: &[u8], (mut a, mut b): (u32, u32)| {
        for pair in data.chunks_exact(8) {
            let word = |offset| if is_big_endian { pair.u32be(offset) } else { pair.u32(offset) }.unwrap();
            a = a.wrapping_add(word(0)).wrapping_add(b);
            b = b.wrapping_add(word(4)).wrapping_add(a);
        }
        (a, b)
    };
    let mut sums = checksum(&header[..24], (0, 0));
    if sums != (header.u32be(24).ok()?, header.u32be(28).ok()?) {
        return None;
    }

    let mut out = database.to_vec();
    let mut transaction = Vec::new();
    for frame in wal[HEADER_SIZE..].chunks_exact(FRAME_HEADER_SIZE + page_size) {
        let (frame_header, page) = frame.split_at(FRAME_HEADER_SIZE);
        sums = checksum(page, checksum(&frame_header[..8], sums));
        let is_valid = frame_header[8..16] == header[16..24]
            && sums == (frame_header.u32be(16).unwrap(), frame_header.u32be(20).unwrap());
        // The remainder of the file is left from an earlier use of the log.
        if !is_valid {
            break;
        }
        transaction.push((frame_header.u32be(0).unwrap() as usize, page));
        let number_of_pages = frame_header.u32be(4).unwrap() as usize;
        if number_of_pages != 0 {
            out.resize(number_of_pages.checked_mul(page_size)?, 0);
            for (number, page) in transaction.drain(..) {
                let offset = number.checked_sub(1)?.checked_mul(page_size)?;
                if let Some(target) = out.get_mut(offset..offset + page_size) {
                    target.copy_from_slice(page);
                }
            }
        }
    }
    Some(out)
}
