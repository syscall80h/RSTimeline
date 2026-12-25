//! PL/SQL Recall files of Oracle PL/SQL Developer.

use crate::bytes::{ascii, until_nul, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

pub fn parse(ctx: &Ctx) -> Result<()> {
    const PARSER: &str = "pls_recall";
    const RECORD_SIZE: usize = 4125;
    const KEYWORDS: [&str; 14] = [
        "begin", "commit", "create", "declare", "drop", "end", "exception", "execute", "insert", "replace", "rollback",
        "select", "set", "update",
    ];
    /// Days since 1899-12-30, from the year 1 until 2173.
    const SUPPORTED_DATES: std::ops::Range<f64> = -693_593.0..100_000.0;

    for (index, record) in ctx.data.chunks_exact(RECORD_SIZE).enumerate() {
        let text = |start: usize, end: usize| until_nul(&record[start..end]);
        let (username, database_name, query) = (text(12, 43), text(43, 124), text(124, RECORD_SIZE));
        let time = record.f64(4)?;
        if index == 0 {
            let first_word = ascii(query.split(|b| *b == b' ').next().unwrap_or(b"")).to_lowercase();
            let is_supported = username.len() < 31
                && database_name.len() < 81
                && (time == 0.0 || time.abs() >= 0.0001)
                && SUPPORTED_DATES.contains(&time)
                && KEYWORDS.contains(&first_word.as_str());
            if !is_supported {
                return Err(Error::WrongParser);
            }
        }
        let is_supported = (-693_593.0..=2_958_465.0).contains(&time);
        let mut event = EventData::new("pls_recall:entry");
        event.corrupted = !is_supported;
        event
            .set("database_name", ascii(database_name))
            .set("offset", index * RECORD_SIZE)
            .set("query", ascii(query))
            .set("sequence_number", record.u32(0)?)
            .set("username", ascii(username))
            .set("written_time", is_supported.then(|| Dt::delphi(time)));
        ctx.emit(PARSER, event);
    }
    if ctx.data.len() < RECORD_SIZE {
        return Err(Error::WrongParser);
    }
    Ok(())
}
