//! SleuthKit version 3 bodyfiles.

use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};

const PARSER: &str = "bodyfile";

/// Decodes the escape sequences of a name, unless it contains control characters.
fn unescape_name(name: &str) -> String {
    let is_control = |c: char| matches!(c as u32, 0..32 | 127..160);
    if name.chars().any(is_control) || !name.contains('\\') {
        return name.to_owned();
    }
    let mut text = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(start) = rest.find("\\x") {
        let digits = rest.get(start + 2..start + 4).filter(|d| !d.contains(|c: char| c.is_ascii_uppercase()));
        let character = digits.and_then(|d| u8::from_str_radix(d, 16).ok()).map(char::from).filter(|c| is_control(*c));
        text.push_str(&rest[..start]);
        match character {
            Some(character) => {
                text.push(character);
                rest = &rest[start + 4..];
            }
            None => {
                text.push_str("\\x");
                rest = &rest[start + 2..];
            }
        }
    }
    text.push_str(rest);
    text.replace("\\|", "|").replace("\\\\", "\\")
}

fn parse_line(ctx: &Ctx, offset: usize, line: &str, is_first: bool) -> Result<()> {
    // The name can contain the separator, hence the values after it are taken from the end.
    let mut values = line.trim_end_matches('\n').rsplitn(10, '|');
    let mut next = || values.next().ok_or(());
    let mut read_values = || {
        let numbers = [next()?, next()?, next()?, next()?, next()?, next()?, next()?].map(str::trim);
        let (mode, inode) = (next()?, next()?);
        let (md5, name) = next()?.split_once('|').ok_or(())?;
        Ok::<_, ()>((numbers, mode, inode, md5, name))
    };
    let values = read_values();
    let Ok(([creation, change, modification, access, size, group, owner], mode, inode, md5, name)) = values else {
        return Err("invalid number of values".to_owned().into());
    };

    let mut is_valid = matches!(md5.len(), 0 | 32) && md5.bytes().all(|b| b.is_ascii_hexdigit()) || md5 == "0";
    let mut parse_time = |text: &str| {
        let value = text.parse::<f64>().ok();
        is_valid &= text.is_empty() || value.is_some();
        value.filter(|value| *value != 0.0).map(|value| {
            let time = if value.trunc() == value { Dt::posix(value as i64) } else { Dt::posix_ns((value * 1e9) as i128) };
            time.local()
        })
    };
    let times = [creation, change, modification, access].map(&mut parse_time);
    let mut parse_integer = |text: &str| {
        let value = text.parse::<i64>().ok();
        is_valid &= text.is_empty() || value.is_some();
        value
    };
    let [size, group, owner] = [size, group, owner].map(&mut parse_integer);
    if !is_valid {
        if is_first {
            return Err(Error::WrongParser);
        }
        ctx.warn(PARSER, format!("invalid value in line at offset: {}", offset));
    }
    // NTFS file references consist of an entry and a sequence number.
    let inode = inode.split('-').next().and_then(|inode| inode.trim().parse::<u64>().ok()).map(|inode| {
        let entry = inode & 0xffff_ffff_ffff;
        if inode >> 48 != 0 && entry <= u32::MAX as u64 { entry } else { inode }
    });
    let mut name = unescape_name(name);
    let mut target = String::new();
    if mode.starts_with('l') {
        if let Some((link, link_target)) = name.rsplit_once(" -> ") {
            (name, target) = (link.to_owned(), link_target.to_owned());
        }
    }
    let [creation_time, change_time, modification_time, access_time] = times;
    ctx.emit(
        PARSER,
        EventData::new("fs:bodyfile:entry")
            .with("access_time", access_time)
            .with("change_time", change_time)
            .with("creation_time", creation_time)
            .with("filename", name)
            .with("group_identifier", group)
            .with("inode", inode.map(|inode| inode.to_string()))
            .with("md5", Some(md5).filter(|md5| *md5 != "0"))
            .with("mode_as_string", Some(mode).filter(|mode| !mode.is_empty()))
            .with("modification_time", modification_time)
            .with("offset", offset)
            .with("owner_identifier", owner.map(|owner| owner.to_string()))
            .with("size", size)
            .with("symbolic_link_target", Value::from(target)),
    );
    Ok(())
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const MAXIMUM_NUMBER_OF_COMMENTS: usize = 10;

    let mut offset = 0;
    let mut is_first = true;
    let mut number_of_comments = 0;
    for line in ctx.data.split_inclusive(|b| *b == b'\n') {
        if line.starts_with(b"#") {
            number_of_comments += 1;
            if is_first && number_of_comments > MAXIMUM_NUMBER_OF_COMMENTS {
                return Err(Error::WrongParser);
            }
        } else {
            if is_first && line.iter().filter(|b| **b == b'|').count() < 10 {
                return Err(Error::WrongParser);
            }
            match parse_line(ctx, offset, &String::from_utf8_lossy(line), is_first) {
                Err(Error::Failure(message)) => ctx.warn(PARSER, format!("{} at offset: {}", message, offset)),
                result => result?,
            }
            is_first = false;
        }
        offset += line.len();
    }
    if is_first {
        return Err(Error::WrongParser);
    }
    Ok(())
}
