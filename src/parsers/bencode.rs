//! Bencoded files of BitTorrent clients.

use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::EventData;

pub const PLUGINS: &[&str] = &["bencode_transmission", "bencode_utorrent"];

enum Item<'a> {
    Integer(i64),
    Text(&'a [u8]),
    List(Vec<Item<'a>>),
    Dictionary(Vec<(&'a [u8], Item<'a>)>),
}

impl<'a> Item<'a> {
    fn get(&self, name: &str) -> Option<&Item<'a>> {
        match self {
            Item::Dictionary(items) => items.iter().find(|(key, _)| *key == name.as_bytes()).map(|(_, value)| value),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<String> {
        match self.get(name)? {
            Item::Text(text) => Some(String::from_utf8_lossy(text).into_owned()),
            _ => None,
        }
    }

    fn integer(&self, name: &str) -> Option<i64> {
        match self.get(name)? {
            Item::Integer(value) => Some(*value),
            _ => None,
        }
    }

    fn time(&self, name: &str) -> Option<Dt> {
        self.integer(name).filter(|time| *time != 0).map(Dt::posix)
    }
}

/// Reads an item and returns it with the remaining data.
fn read_item(data: &[u8], depth: usize) -> Option<(Item<'_>, &[u8])> {
    if depth > 64 {
        return None;
    }
    let read_number = |data: &[u8], end: u8| {
        let size = data.iter().take(21).position(|byte| *byte == end)?;
        Some((std::str::from_utf8(&data[..size]).ok()?.parse::<i64>().ok()?, size + 1))
    };
    match data.first()? {
        b'i' => {
            let (value, size) = read_number(&data[1..], b'e')?;
            Some((Item::Integer(value), &data[1 + size..]))
        }
        b'l' => {
            let (mut items, mut data) = (Vec::new(), &data[1..]);
            while *data.first()? != b'e' {
                let (item, rest) = read_item(data, depth + 1)?;
                items.push(item);
                data = rest;
            }
            Some((Item::List(items), &data[1..]))
        }
        b'd' => {
            let (mut items, mut data) = (Vec::new(), &data[1..]);
            while *data.first()? != b'e' {
                let (Item::Text(key), rest) = read_item(data, depth + 1)? else { return None };
                let (value, rest) = read_item(rest, depth + 1)?;
                items.push((key, value));
                data = rest;
            }
            Some((Item::Dictionary(items), &data[1..]))
        }
        _ => {
            let (size, start) = read_number(data, b':')?;
            let end = start.checked_add(usize::try_from(size).ok()?)?;
            Some((Item::Text(data.get(start..end)?), &data[end..]))
        }
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    if !matches!(ctx.data, [b'd', b'0'..=b'9', ..]) {
        return Err(Error::WrongParser);
    }
    let (root, _) = read_item(ctx.data, 0).ok_or(Error::WrongParser)?;
    let transmission = ["activity-date", "added-date", "destination", "done-date", "seeding-time-seconds"];
    if transmission.into_iter().all(|name| root.get(name).is_some()) && ctx.app.enabled("bencode/bencode_transmission") {
        ctx.emit(
            "bencode/bencode_transmission",
            EventData::new("p2p:bittorrent:transmission")
                .with("added_time", root.time("added-date"))
                .with("destination", root.text("destination"))
                .with("downloaded_time", root.time("done-date"))
                .with("last_activity_time", root.time("activity-date"))
                .with("seedtime", root.integer("seeding-time-seconds").map(|time| time.div_euclid(60))),
        );
    }
    let Item::Dictionary(items) = &root else { return Ok(()) };
    if root.get(".fileguard").is_some() && ctx.app.enabled("bencode/bencode_utorrent") {
        for (_, torrent) in items.iter().filter(|(key, _)| String::from_utf8_lossy(key).contains(".torrent")) {
            let modification_times: Vec<Dt> = match torrent.get("modtimes") {
                Some(Item::List(times)) => times
                    .iter()
                    .filter_map(|time| match time {
                        Item::Integer(time) if *time != 0 => Some(Dt::posix(*time)),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let mut event = EventData::new("p2p:bittorrent:utorrent")
                .with("added_time", torrent.time("added_on"))
                .with("caption", torrent.text("caption"))
                .with("destination", torrent.text("path"))
                .with("downloaded_time", torrent.time("completed_on"))
                .with("seedtime", torrent.integer("seedtime").map(|time| time.div_euclid(60)));
            if !modification_times.is_empty() {
                event.set("modification_times", modification_times);
            }
            ctx.emit("bencode/bencode_utorrent", event);
        }
    }
    Ok(())
}
