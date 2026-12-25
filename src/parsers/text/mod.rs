//! Text based logs.
//!
//! The format of a log is described by regular expressions of which the named groups are the attributes of the event.

mod apple;
mod applications;
mod linux;
mod syslog;
mod viminfo;
mod web;
mod windows;

pub use syslog::FACILITIES as SYSLOG_FACILITIES;

use std::borrow::Cow;
use std::sync::{LazyLock, OnceLock};

use memchr::memmem;
use regex::{CaptureLocations, Regex};

use crate::datetime::{month_number, parse_iso8601, Dt, Sub};
use crate::engine::{Ctx, DateLess, Error, Result};
use crate::value::{EventData, Value};

/// Number of bytes that is used to determine the format.
const WINDOW_SIZE: usize = 65536;

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Utf8,
    /// The code page of the system.
    Windows1252,
    Utf16,
}

struct Plugin {
    name: &'static str,
    encoding: Encoding,
    /// Texts of which one must be present in the first part of a log.
    literals: &'static [&'static str],
    /// Expressions of which one must match the start of a log.
    verify: &'static [&'static str],
    parse: fn(&mut Log),
}

/// Every plugin in the order in which they are tried.
static PLUGINS: LazyLock<Vec<&Plugin>> = LazyLock::new(|| {
    let plugins: [&[Plugin]; 6] =
        [&linux::PLUGINS, &apple::PLUGINS, &applications::PLUGINS, &windows::PLUGINS, &syslog::PLUGINS, &web::PLUGINS];
    let mut plugins: Vec<&Plugin> = plugins.into_iter().flatten().collect();
    plugins.sort_by_key(|plugin| plugin.name);
    plugins
});

impl Plugin {
    /// Tests if the first part of a file has the format of the log.
    fn matches(&self, index: usize, text: &str) -> bool {
        static EXPRESSIONS: [OnceLock<Vec<Regex>>; 64] = [const { OnceLock::new() }; 64];
        let literals = self.literals;
        if !literals.is_empty() && !literals.iter().any(|literal| memmem::find(text.as_bytes(), literal.as_bytes()).is_some()) {
            return false;
        }
        let expressions = EXPRESSIONS[index].get_or_init(|| {
            self.verify.iter().map(|expression| compile(r"\A[ \t\r\n]*", expression)).collect()
        });
        expressions.iter().any(|expression| expression.is_match(text))
    }
}

pub fn plugin_names() -> impl Iterator<Item = &'static str> {
    PLUGINS.iter().map(|plugin| plugin.name)
}

/// How the text of a group is converted to the value of an attribute.
#[derive(Clone, Copy)]
enum Conversion {
    Text,
    /// Without surrounding whitespace, `None` if nothing is left.
    Stripped,
    /// `None` if the text is "-".
    Dash,
    /// Combination of stripped and dash.
    StrippedDash,
    Integer,
    /// Integer if it is a number and text otherwise.
    Number,
    /// Combination of number and dash.
    NumberDash,
    /// ISO 8601 date and time in microseconds.
    Time,
}

/// Regular expression for a line of a log.
///
/// A space matches any amount of whitespace and names between `<` and `>` are replaced by a common expression.
/// The groups `Y`, `M`, `D`, `h`, `m`, `s`, `f` and `z` contain the time. The name of any other group is the name of
/// an attribute, followed by the conversion.
struct Pattern {
    expression: &'static str,
    compiled: OnceLock<Compiled>,
}

struct Compiled {
    regex: Regex,
    attributes: Vec<(usize, &'static str, Conversion)>,
    /// Groups of the parts of the time.
    time: [Option<usize>; 8],
}

impl Pattern {
    const fn new(expression: &'static str) -> Pattern {
        Pattern { expression, compiled: OnceLock::new() }
    }

    fn get(&self) -> &Compiled {
        self.compiled.get_or_init(|| {
            let regex = compile("", self.expression);
            let mut compiled = Compiled { regex, attributes: Vec::new(), time: [None; 8] };
            for (index, name) in compiled.regex.capture_names().enumerate() {
                let Some(name) = name else { continue };
                if let Some(part) = "YMDhmsfz".find(name).filter(|_| name.len() == 1) {
                    compiled.time[part] = Some(index);
                    continue;
                }
                let (name, conversion) = name.split_once('.').unwrap_or((name, ""));
                let conversion = match conversion {
                    "" => Conversion::Text,
                    "s" => Conversion::Stripped,
                    "d" => Conversion::Dash,
                    "sd" => Conversion::StrippedDash,
                    "i" => Conversion::Integer,
                    "n" => Conversion::Number,
                    "nd" => Conversion::NumberDash,
                    "t" => Conversion::Time,
                    _ => unreachable!("unsupported conversion"),
                };
                compiled.attributes.push((index, crate::value::intern(name), conversion));
            }
            compiled
        })
    }
}

/// Compiles an expression after replacing the common parts.
fn compile(prefix: &str, expression: &str) -> Regex {
    const IPV4: &str = r"(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}";
    const HEX: &str = "[0-9a-fA-F]{1,4}";
    let ip = format!("(?:{IPV4}|{HEX}(?::{HEX}){{7}}|::(?:ffff|FFFF):{IPV4}|(?:{HEX}(?::{HEX}){{0,6}})?::(?:{HEX}(?::{HEX}){{0,6}})?)");
    let expression = expression
        .replace(' ', r"[ \t\r\n]*")
        .replace("<eol>", r"[ \t\r]*(?:\n|\z)")
        .replace("<ymd>", r"(?P<Y>[0-9]{4})-(?P<M>[0-9]{2})-(?P<D>[0-9]{2})")
        .replace("<hms>", r"(?P<h>[0-9]{2}):(?P<m>[0-9]{2}):(?P<s>[0-9]{2})")
        .replace("<ip>", &ip);
    Regex::new(&format!("{prefix}(?:{expression})")).expect("valid expression")
}

/// A line that matched one of the expressions.
struct Match<'m, 't> {
    text: &'t str,
    compiled: &'m Compiled,
    locations: &'m CaptureLocations,
    /// Offset of the line in the text of the log.
    offset: usize,
    /// Text after the line that is not a line by itself.
    rest: &'t str,
}

impl<'t> Match<'_, 't> {
    fn group(&self, index: usize) -> Option<&'t str> {
        self.locations.get(index).map(|(start, end)| &self.text[start..end])
    }

    /// Text of the group of an attribute.
    fn get(&self, name: &str) -> Option<&'t str> {
        let (index, ..) = self.compiled.attributes.iter().find(|(_, attribute, _)| *attribute == name)?;
        self.group(*index)
    }

    /// Creates an event with the attributes of which the name does not start with an underscore.
    fn event(&self, data_type: &'static str) -> EventData {
        let mut event = EventData::new(data_type);
        for (index, name, conversion) in &self.compiled.attributes {
            let Some(text) = self.group(*index).filter(|_| !name.starts_with('_')) else { continue };
            let value = match conversion {
                Conversion::Text => text.into(),
                Conversion::Stripped => Some(text.trim()).filter(|text| !text.is_empty()).into(),
                Conversion::Dash => Some(text).filter(|text| *text != "-").into(),
                Conversion::StrippedDash => Some(text.trim()).filter(|text| !matches!(*text, "" | "-")).into(),
                Conversion::Integer => text.parse::<i64>().ok().into(),
                Conversion::Number | Conversion::NumberDash => match text.parse::<i64>() {
                    Ok(number) if !text.starts_with('-') => number.into(),
                    _ if text == "-" && matches!(conversion, Conversion::NumberDash) => Value::None,
                    _ => text.into(),
                },
                Conversion::Time => parse_iso8601(text, "us").into(),
            };
            event.set(name, value);
        }
        event
    }
}

/// Completes dates without a year, using the order of the lines.
#[derive(Default)]
struct RelativeYear {
    year: i32,
    month: u32,
    relative_year: i32,
}

impl RelativeYear {
    fn set(&mut self, year: i32, month: u32) {
        *self = RelativeYear { year, month, relative_year: 0 };
    }

    fn update(&mut self, month: u32) {
        if self.month != 0 {
            if month + 1 < self.month {
                self.relative_year += 1;
                self.year += 1;
            } else if self.relative_year > 0 && self.month == 1 && month == 12 {
                self.relative_year -= 1;
                self.year -= 1;
            }
        }
        self.month = month;
    }
}

/// A log that is being parsed.
struct Log<'a> {
    ctx: &'a Ctx<'a>,
    chain: String,
    text: &'a str,
    /// Size of the header.
    position: usize,
    date: RelativeYear,
    /// Dates without year were seen.
    is_date_less: bool,
    /// End of the last value that continued on the next lines.
    extended: usize,
}

impl<'a> Log<'a> {
    fn emit(&self, event: EventData) {
        self.ctx.emit(&self.chain, event);
    }

    fn warn(&self, message: impl std::fmt::Display) {
        self.ctx.warn(&self.chain, message);
    }

    /// Determines the time of a line, which is relative if there is no year.
    fn time(&mut self, line: &Match) -> Option<Dt> {
        let part = |index: usize| line.compiled.time[index].and_then(|group| line.group(group));
        let number = |index: usize| part(index)?.parse::<u32>().ok();
        let month = part(1).and_then(|text| text.parse().ok().or_else(|| month_number(text)))?;
        let sub = match part(6) {
            None => Sub::None,
            Some(digits) if digits.len() == 3 => Sub::Milli(digits.parse().ok()?),
            Some(digits) => Sub::Micro(digits[..digits.len().min(6)].parse().ok()?),
        };
        let (day, hours, minutes, seconds) = (number(2)?, number(3)?, number(4)?, number(5)?);
        let time = match part(0) {
            Some(year) => {
                let year = year.parse::<i32>().ok()? + if year.len() == 2 { 2000 } else { 0 };
                Dt::elements_sub(year, month, day, hours, minutes, seconds, sub)?
            }
            None => {
                self.is_date_less = true;
                if !(1..=12).contains(&month) {
                    return None;
                }
                self.date.update(month);
                Dt::delta(self.date.relative_year, month, day, hours, minutes, seconds, sub)?
            }
        };
        let Some(offset) = part(7) else { return Some(time) };
        let digits: String = offset.chars().filter(char::is_ascii_digit).collect();
        let minutes = match digits.len() {
            2 => digits.parse::<i32>().ok()? * 60,
            _ => digits[..2].parse::<i32>().ok()? * 60 + digits[2..].parse::<i32>().ok()?,
        };
        Some(time.offset(if offset.starts_with('-') { -minutes } else { minutes }))
    }

    /// Runs the handler for every line that matches one of the expressions.
    ///
    /// The handler is given the index of the expression and returns `None` for a line that is not supported.
    fn lines(&mut self, patterns: &[&Pattern], mut handler: impl FnMut(&mut Self, usize, &Match) -> Option<()>) {
        const MAXIMUM_CONSECUTIVE_FAILURES: usize = 20;
        const MAXIMUM_LINES: usize = 8;
        let mut patterns: Vec<_> = patterns.iter().map(|pattern| pattern.get()).map(|c| (c, c.regex.capture_locations())).collect();
        let mut failures = 0;
        while let Some(text) = self.text.get(self.position..).filter(|text| !text.is_empty()) {
            let line_size = memchr::memchr(b'\n', text.as_bytes()).map_or(text.len(), |size| size + 1);
            let line = &text[..line_size];
            if line.trim().is_empty() {
                self.position += line_size;
                continue;
            }
            let mut best = find_first(&mut patterns, line, line_size);
            if best.is_none() {
                // Values can continue on the next lines.
                let next_lines = memchr::memchr_iter(b'\n', &text.as_bytes()[line_size..]).nth(MAXIMUM_LINES - 2);
                let window = next_lines.map_or(text.len(), |size| line_size + size + 1);
                best = find_first(&mut patterns, &text[..window], line_size);
            }
            let mut size = line_size;
            let start = self.position;
            let is_supported = best.is_some_and(|index| {
                let (compiled, locations) = &patterns[index];
                size = locations.get(0).unwrap().1.max(1);
                let line = Match { text, compiled, locations, offset: self.position, rest: "" };
                handler(self, index, &line).is_some()
            });
            self.position = (self.position + size).max(self.extended);
            if best.is_some() {
                failures = 0;
            } else {
                failures += 1;
            }
            if !is_supported {
                self.warn(format_args!("unable to parse log line at offset: {}", start));
            }
            if failures > MAXIMUM_CONSECUTIVE_FAILURES {
                self.warn("more than 20 consecutive lines could not be parsed");
                break;
            }
        }
    }

    /// Runs the handler for every line that matches the expression, together with the text until the next match.
    ///
    /// Returns the text before the first match.
    fn records(&mut self, pattern: &Pattern, mut handler: impl FnMut(&mut Self, &Match) -> Option<()>) -> &'a str {
        let compiled = pattern.get();
        let (mut locations, mut next_locations) = (compiled.regex.capture_locations(), compiled.regex.capture_locations());
        let text = &self.text[self.position..];
        let mut next = compiled.regex.captures_read(&mut locations, text).map(|found| found.range());
        let head = &text[..next.as_ref().map_or(text.len(), |range| range.start)];
        while let Some(range) = next {
            next = compiled.regex.captures_read_at(&mut next_locations, text, range.end).map(|found| found.range());
            let rest = &text[range.end..next.as_ref().map_or(text.len(), |next| next.start)];
            let line = Match { text, compiled, locations: &locations, offset: self.position + range.start, rest };
            if handler(self, &line).is_none() {
                self.warn(format_args!("unable to parse log line at offset: {}", line.offset));
            }
            std::mem::swap(&mut locations, &mut next_locations);
        }
        head
    }

    /// Returns the text from the offset until the next line that matches the boundary.
    fn extend(&mut self, offset: usize, boundary: &Pattern) -> &'a str {
        let text = self.text;
        let mut end = offset;
        while let Some(size) = memchr::memchr(b'\n', &text.as_bytes()[end..]) {
            end += size;
            let next = &text[end + 1..];
            let next = &next[..next.find('\n').unwrap_or(next.len())];
            if end + 1 == text.len() || boundary.get().regex.is_match(next) {
                self.extended = end;
                return &text[offset..end];
            }
            end += 1;
        }
        self.extended = text.len();
        &text[offset..]
    }
}

/// Determines which of the expressions is the first to match before the end of the line.
fn find_first(patterns: &mut [(&Compiled, CaptureLocations)], text: &str, line_size: usize) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (index, (compiled, locations)) in patterns.iter_mut().enumerate() {
        let start = compiled.regex.captures_read(locations, text).map_or(usize::MAX, |found| found.start());
        if start < line_size && best.is_none_or(|(_, best)| start < best) {
            best = Some((index, start));
        }
        if start == 0 {
            break;
        }
    }
    best.map(|(index, _)| index)
}

/// Decodes a text and replaces the line endings by "\n".
fn decode(data: &[u8], encoding: Encoding) -> Cow<'_, str> {
    let text = match encoding {
        Encoding::Utf8 => match std::str::from_utf8(data) {
            Ok(text) => Cow::Borrowed(text),
            Err(_) => Cow::Owned(crate::bytes::utf8_backslash(data)),
        },
        Encoding::Windows1252 if data.is_ascii() => Cow::Borrowed(std::str::from_utf8(data).unwrap()),
        Encoding::Windows1252 => Cow::Owned(crate::bytes::cp1252(data)),
        Encoding::Utf16 => Cow::Owned(crate::bytes::utf16(data)),
    };
    let text = match text {
        Cow::Borrowed(text) => Cow::Borrowed(text.strip_prefix('\u{feff}').unwrap_or(text)),
        Cow::Owned(text) => Cow::Owned(text.strip_prefix('\u{feff}').map(str::to_owned).unwrap_or(text)),
    };
    if memmem::find(text.as_bytes(), b"\r\n").is_none() {
        return text;
    }
    let mut normalized = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        match line.strip_suffix('\n') {
            Some(line) => {
                normalized.push_str(line.trim_end_matches('\r'));
                normalized.push('\n');
            }
            None => normalized.push_str(line),
        }
    }
    Cow::Owned(normalized)
}

/// Decodes the first part of the data, `None` if it is not a text.
fn decode_start(data: &[u8], encoding: Encoding) -> Option<Cow<'_, str>> {
    let mut start = &data[..data.len().min(WINDOW_SIZE)];
    match encoding {
        Encoding::Utf8 => {
            if let Err(error) = std::str::from_utf8(start) {
                // The last character can be incomplete.
                if error.error_len().is_some() || start.len() < WINDOW_SIZE {
                    return None;
                }
                start = &start[..error.valid_up_to()];
            }
        }
        Encoding::Windows1252 => {
            if start.iter().any(|b| matches!(b, 0x81 | 0x8d | 0x8f | 0x90 | 0x9d)) {
                return None;
            }
        }
        Encoding::Utf16 => {
            // Rules out most other files without having to decode them.
            if start.len() % 2 != 0 || memchr::memchr(0, start).is_none() {
                return None;
            }
        }
    }
    // Control characters such as those to separate values of audit records or for colors in chats are supported.
    let is_binary = |byte: u8| {
        matches!(byte, 0 | 1 | 4..=6 | 0x0b | 0x0e | 0x10..=0x15 | 0x17..=0x1a | 0x1c | 0x1e | 0x7f)
    };
    if encoding != Encoding::Utf16 && start.iter().any(|b| is_binary(*b)) {
        return None;
    }
    let text = decode(start, encoding);
    if encoding == Encoding::Utf16 && text.chars().any(|c| u8::try_from(c).is_ok_and(is_binary) || c == '\u{fffd}') {
        return None;
    }
    Some(text)
}

/// Dates of the file, used for logs without a year.
fn file_dates(ctx: &Ctx) -> Vec<(i32, i32, i32)> {
    let dates = |entry: &crate::vfs::Entry| {
        let times = [&entry.times.change, &entry.times.creation, &entry.times.modification];
        let days = times.into_iter().flatten().filter_map(Dt::micros).map(|time| time.div_euclid(86_400_000_000));
        let dates = days.map(|days| crate::datetime::civil_from_days(days as i64));
        dates.map(|(year, month, day)| (year as i32, month as i32, day as i32)).collect::<Vec<_>>()
    };
    let own = dates(ctx.entry);
    match ctx.entry.fs.container() {
        Some(container) if own.is_empty() => dates(container),
        _ => own,
    }
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    for encoding in [Encoding::Utf8, Encoding::Windows1252, Encoding::Utf16] {
        let Some(start) = decode_start(ctx.data, encoding) else { continue };
        let candidates = PLUGINS.iter().enumerate().filter(|(_, plugin)| plugin.encoding == encoding);
        let mut candidates = candidates.filter(|(_, plugin)| ctx.app.enabled(&format!("text/{}", plugin.name)));
        let plugin = candidates.find(|(index, plugin)| plugin.matches(*index, &start));
        let Some((_, plugin)) = plugin else { continue };
        let text = decode(ctx.data, encoding);
        let mut log = Log {
            ctx,
            chain: format!("text/{}", plugin.name),
            text: &text,
            position: 0,
            date: RelativeYear::default(),
            is_date_less: false,
            extended: 0,
        };
        let dates = file_dates(ctx);
        log.date.year = dates.iter().min().map_or(0, |date| date.0);
        (plugin.parse)(&mut log);
        if log.is_date_less {
            ctx.set_date_less(DateLess {
                year_only: true,
                earliest: dates.iter().min().copied(),
                last_relative: Some((log.date.relative_year, 0, 0)),
                latest: dates.iter().max().copied(),
            });
        }
        return Ok(());
    }
    Err(Error::WrongParser)
}
