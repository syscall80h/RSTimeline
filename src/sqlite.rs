//! SQLite helpers.

use rusqlite::{Connection, DatabaseName};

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
