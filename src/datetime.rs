//! Date and time values, equivalent to the dfDateTime classes used by Plaso.
//!
//! A value keeps its original representation so it can be serialized without
//! loss and is only converted to microseconds since the POSIX epoch for sorting.

use crate::value::write_py_float;
use std::fmt::Write;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Filetime,
    Posix,
    PosixMilli,
    PosixMicro,
    PosixNano,
    Java,
    WebKit,
    Hfs,
    Uuid,
    FatTimestamp,
    Cocoa,
    Apfs,
    /// Time of The Sleuth Kit, without fraction of second.
    Tsk,
}

struct KindInfo {
    name: &'static str,
    ticks: i128,
    epoch_offset: i128,
    min: i128,
    max: i128,
}

const I64MIN: i128 = i64::MIN as i128;
const I64MAX: i128 = i64::MAX as i128;

impl Kind {
    fn info(self) -> KindInfo {
        let k = |name, ticks, epoch_offset, min, max| KindInfo { name, ticks, epoch_offset, min, max };
        match self {
            Kind::Filetime => k("Filetime", 10_000_000, 11_644_473_600, 0, u64::MAX as i128),
            Kind::Posix => k("PosixTime", 1, 0, i128::MIN, i128::MAX),
            Kind::PosixMilli => k("PosixTimeInMilliseconds", 1000, 0, i128::MIN, i128::MAX),
            Kind::PosixMicro => k("PosixTimeInMicroseconds", 1_000_000, 0, i128::MIN, i128::MAX),
            Kind::PosixNano => k("PosixTimeInNanoseconds", 1_000_000_000, 0, i128::MIN, i128::MAX),
            Kind::Java => k("JavaTime", 1000, 0, I64MIN, I64MAX),
            Kind::WebKit => k("WebKitTime", 1_000_000, 11_644_473_600, I64MIN, I64MAX),
            Kind::Hfs => k("HFSTime", 1, 2_082_844_800, 0, u32::MAX as i128),
            Kind::Uuid => k("UUIDTime", 10_000_000, 12_219_292_800, 0, (1i128 << 60) - 1),
            Kind::FatTimestamp => k("FATTimestamp", 100, -315_532_800, 0, i128::MAX),
            Kind::Cocoa => k("CocoaTime", 1, -978_307_200, i128::MIN, i128::MAX),
            Kind::Apfs => k("APFSTime", 1_000_000_000, 0, I64MIN, I64MAX),
            Kind::Tsk => k("TSKTime", 1, 0, I64MIN, I64MAX),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatKind {
    Cocoa,
    Posix,
    OleAutomation,
    Delphi,
}

/// Precision of the sub second part of time elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sub {
    None,
    Milli(u32),
    Micro(u32),
    Nano(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Repr {
    Int(Kind, i128),
    Float(FloatKind, f64),
    Fat(u32),
    /// Year, month, day, hours, minutes, seconds.
    Elements([i32; 6], Sub),
    /// Year, month, day of week, day of month, hours, minutes, seconds, milliseconds.
    Systemtime([u16; 8]),
    Semantic(&'static str, Arc<str>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Dt {
    pub repr: Repr,
    pub is_delta: bool,
    pub is_local: bool,
    /// Offset from UTC in minutes.
    pub tz_offset: Option<i32>,
    pub tz_hint: Option<Arc<str>>,
    pub precision: Option<&'static str>,
}

pub fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

pub fn days_per_month(year: i64, month: i32) -> i32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Number of days since 1970-01-01 in the proleptic Gregorian calendar.
pub fn days_from_civil(y: i64, m: i32, d: i32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}

fn seconds_from_elements(e: &[i32; 6], is_delta: bool) -> Option<i64> {
    let [y, mo, d, h, mi, s] = *e;
    if !(1..=12).contains(&mo) || d < 1 {
        return None;
    }
    let mut max = days_per_month(y as i64, mo);
    if mo == 2 && is_delta {
        max = 29;
    }
    if d > max || !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..60).contains(&s) {
        return None;
    }
    Some(days_from_civil(y as i64, mo, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s as i64)
}

/// Division rounding half away from zero.
fn div_half_up(n: i128, d: i128) -> i128 {
    let q = (n.abs() + d / 2) / d;
    if n < 0 {
        -q
    } else {
        q
    }
}

/// Converts seconds to microseconds with exact half up rounding.
fn float_seconds_to_micros(v: f64) -> i128 {
    let whole = v.trunc();
    let frac = v - whole;
    // Below 2^-80 the remainder can no longer influence the rounding.
    let scaled = (frac * (1u128 << 80) as f64) as i128;
    let micros = whole as i128 * 1_000_000;
    let product = scaled * 1_000_000;
    let half = 1i128 << 79;
    micros + if product >= 0 { (product + half) >> 80 } else { -((-product + half) >> 80) }
}

impl Dt {
    fn from_repr(repr: Repr) -> Dt {
        Dt { repr, is_delta: false, is_local: false, tz_offset: None, tz_hint: None, precision: None }
    }
    pub fn int(kind: Kind, v: impl Into<i128>) -> Dt {
        Dt::from_repr(Repr::Int(kind, v.into()))
    }
    pub fn filetime(v: u64) -> Dt {
        Dt::int(Kind::Filetime, v)
    }
    pub fn posix(v: impl Into<i128>) -> Dt {
        Dt::int(Kind::Posix, v)
    }
    pub fn posix_ms(v: impl Into<i128>) -> Dt {
        Dt::int(Kind::PosixMilli, v)
    }
    pub fn posix_us(v: impl Into<i128>) -> Dt {
        Dt::int(Kind::PosixMicro, v)
    }
    pub fn posix_ns(v: impl Into<i128>) -> Dt {
        Dt::int(Kind::PosixNano, v)
    }
    /// Number of 10 milliseconds since 1980.
    pub fn fat_timestamp(v: i64) -> Dt {
        Dt::int(Kind::FatTimestamp, v)
    }
    pub fn java(v: impl Into<i128>) -> Dt {
        Dt::int(Kind::Java, v)
    }
    pub fn webkit(v: impl Into<i128>) -> Dt {
        Dt::int(Kind::WebKit, v)
    }
    pub fn cocoa(v: f64) -> Dt {
        Dt::from_repr(Repr::Float(FloatKind::Cocoa, v))
    }
    pub fn posix_float(v: f64) -> Dt {
        Dt::from_repr(Repr::Float(FloatKind::Posix, v))
    }
    pub fn ole(v: f64) -> Dt {
        Dt::from_repr(Repr::Float(FloatKind::OleAutomation, v))
    }
    pub fn delphi(v: f64) -> Dt {
        Dt::from_repr(Repr::Float(FloatKind::Delphi, v))
    }
    pub fn semantic(s: &str) -> Dt {
        Dt::from_repr(Repr::Semantic("SemanticTime", s.into()))
    }
    pub fn not_set() -> Dt {
        Dt::from_repr(Repr::Semantic("NotSet", "Not set".into()))
    }
    pub fn never() -> Dt {
        Dt::from_repr(Repr::Semantic("Never", "Never".into()))
    }
    pub fn invalid() -> Dt {
        Dt::from_repr(Repr::Semantic("InvalidTime", "Invalid".into()))
    }

    /// FILETIME where 0 means "Not set", the most common convention in Plaso.
    pub fn filetime_or_not_set(v: u64) -> Dt {
        if v == 0 {
            Dt::not_set()
        } else {
            Dt::filetime(v)
        }
    }

    /// FAT date in the lower and FAT time in the upper 16 bits.
    pub fn fat(v: u32) -> Option<Dt> {
        let e = fat_elements(v);
        seconds_from_elements(&e, false)?;
        Some(Dt::from_repr(Repr::Fat(v)))
    }

    /// Time elements, `None` when a value is out of bounds.
    pub fn elements(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<Dt> {
        Dt::elements_sub(y, mo, d, h, mi, s, Sub::None)
    }

    pub fn elements_sub(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32, sub: Sub) -> Option<Dt> {
        let e = [y, mo as i32, d as i32, h as i32, mi as i32, s as i32];
        seconds_from_elements(&e, false)?;
        Some(Dt::from_repr(Repr::Elements(e, sub)))
    }

    /// Time elements where the year (or the full date) is relative to a base date.
    pub fn delta(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32, sub: Sub) -> Option<Dt> {
        let e = [y, mo as i32, d as i32, h as i32, mi as i32, s as i32];
        if mo != 0 && d != 0 {
            seconds_from_elements(&e, true)?;
        } else if h > 23 || mi > 59 || s > 59 {
            return None;
        }
        let mut dt = Dt::from_repr(Repr::Elements(e, sub));
        dt.is_delta = true;
        Some(dt)
    }

    pub fn systemtime(t: [u16; 8]) -> Option<Dt> {
        if !(1601..=30827).contains(&t[0]) || t[2] > 6 || t[7] > 999 {
            return None;
        }
        let e = [t[0] as i32, t[1] as i32, t[3] as i32, t[4] as i32, t[5] as i32, t[6] as i32];
        seconds_from_elements(&e, false)?;
        Some(Dt::from_repr(Repr::Systemtime(t)))
    }

    pub fn local(mut self) -> Dt {
        self.is_local = true;
        self
    }
    pub fn offset(mut self, minutes: i32) -> Dt {
        self.tz_offset = Some(minutes);
        self
    }
    pub fn hint(mut self, tz: &str) -> Dt {
        self.tz_hint = Some(tz.into());
        self
    }
    pub fn precision(mut self, p: &'static str) -> Dt {
        self.precision = Some(p);
        self
    }

    /// Returns the year, month, day, hours, minutes and seconds, and the sub second part.
    pub fn time_elements(&self) -> Option<([i32; 6], Sub)> {
        match &self.repr {
            Repr::Elements(elements, sub) => Some((*elements, *sub)),
            _ => None,
        }
    }

    /// Replaces the sub second part of time elements.
    pub fn with_sub(mut self, value: Sub) -> Dt {
        if let Repr::Elements(_, sub) = &mut self.repr {
            *sub = value;
        }
        self
    }

    /// Resolves relative time elements using a base date.
    pub fn apply_base_date(&self, base: (i32, i32, i32)) -> Option<Dt> {
        let Repr::Elements(e, sub) = &self.repr else { return None };
        let e = [e[0] + base.0, e[1] + base.1, e[2] + base.2, e[3], e[4], e[5]];
        seconds_from_elements(&e, false)?;
        let mut dt = self.clone();
        dt.repr = Repr::Elements(e, *sub);
        dt.is_delta = false;
        Some(dt)
    }

    /// Microseconds since the POSIX epoch. Semantic times yield 0.
    pub fn micros(&self) -> Option<i128> {
        let micros = match &self.repr {
            Repr::Int(kind, v) => {
                let i = kind.info();
                if *v < i.min || *v > i.max {
                    return None;
                }
                let v = v - i.epoch_offset * i.ticks;
                match i.ticks {
                    t if t <= 1_000_000 => v.checked_mul(1_000_000 / t)?,
                    t => div_half_up(v, t / 1_000_000),
                }
            }
            Repr::Float(kind, v) => {
                if !v.is_finite() || v.abs() > 1e15 {
                    return None;
                }
                match kind {
                    FloatKind::Cocoa => float_seconds_to_micros(*v) + 978_307_200_000_000,
                    FloatKind::Posix => float_seconds_to_micros(*v),
                    _ => {
                        let days = if *v >= 0.0 { *v } else { v.ceil() - (v - v.ceil()) };
                        if *kind == FloatKind::Delphi && !(-693_593.0..2_958_466.0).contains(&days) {
                            return None;
                        }
                        let whole = days.floor();
                        let scaled = ((days - whole) * (1u128 << 60) as f64) as i128;
                        let frac = (scaled * 86_400_000_000 + (1i128 << 59)) >> 60;
                        (whole as i128 - 25_569) * 86_400_000_000 + frac
                    }
                }
            }
            Repr::Fat(v) => seconds_from_elements(&fat_elements(*v), false)? as i128 * 1_000_000,
            Repr::Elements(e, sub) => {
                let seconds = seconds_from_elements(e, self.is_delta)? as i128 * 1_000_000;
                seconds
                    + match *sub {
                        Sub::None => 0,
                        Sub::Milli(v) => v as i128 * 1000,
                        Sub::Micro(v) => v as i128,
                        Sub::Nano(v) => div_half_up(v as i128, 1000),
                    }
            }
            Repr::Systemtime(t) => {
                let e = [t[0] as i32, t[1] as i32, t[3] as i32, t[4] as i32, t[5] as i32, t[6] as i32];
                seconds_from_elements(&e, false)? as i128 * 1_000_000 + t[7] as i128 * 1000
            }
            Repr::Semantic(..) => return Some(0),
        };
        Some(micros - self.tz_offset.unwrap_or(0) as i128 * 60_000_000)
    }

    /// Appends the serialized form, equal to the one of dfDateTime with sorted keys.
    pub fn write_json(&self, out: &mut Vec<u8>) {
        let mut s = String::with_capacity(96);
        let class = match &self.repr {
            Repr::Int(k, _) => k.info().name,
            Repr::Float(FloatKind::Cocoa, _) => "CocoaTime",
            Repr::Float(FloatKind::Posix, _) => "PosixTime",
            Repr::Float(FloatKind::OleAutomation, _) => "OLEAutomationDate",
            Repr::Float(FloatKind::Delphi, _) => "DelphiDateTime",
            Repr::Fat(_) => "FATDateTime",
            Repr::Elements(_, Sub::None) => "TimeElements",
            Repr::Elements(_, Sub::Milli(_)) => "TimeElementsInMilliseconds",
            Repr::Elements(_, Sub::Micro(_)) => "TimeElementsInMicroseconds",
            Repr::Elements(_, Sub::Nano(_)) => "TimeElementsInNanoseconds",
            Repr::Systemtime(_) => "Systemtime",
            Repr::Semantic(name, _) => name,
        };
        let _ = write!(s, "{{\"__class_name__\": \"{}\", \"__type__\": \"DateTimeValues\"", class);
        if let Repr::Fat(v) = &self.repr {
            let _ = write!(s, ", \"fat_date_time\": {}", v);
        }
        if let Repr::Int(Kind::Tsk, _) = &self.repr {
            s.push_str(", \"fraction_of_second\": null");
        }
        if self.is_delta {
            s.push_str(", \"is_delta\": true");
        }
        if self.is_local {
            s.push_str(", \"is_local_time\": true");
        }
        if let Some(p) = self.precision {
            let _ = write!(s, ", \"precision\": \"{}\"", p);
        }
        if let Repr::Semantic(_, v) = &self.repr {
            s.push_str(", \"string\": ");
            out.extend_from_slice(s.as_bytes());
            s.clear();
            crate::output::write_json_str(v, out);
        }
        match &self.repr {
            Repr::Systemtime(t) => {
                let _ = write!(
                    s,
                    ", \"system_time_tuple\": [{}, {}, {}, {}, {}, {}, {}, {}]",
                    t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]
                );
            }
            Repr::Elements(e, sub) => {
                let _ = write!(
                    s,
                    ", \"time_elements_tuple\": [{}, {}, {}, {}, {}, {}",
                    e[0], e[1], e[2], e[3], e[4], e[5]
                );
                if let Sub::Milli(v) | Sub::Micro(v) | Sub::Nano(v) = sub {
                    let _ = write!(s, ", {}", v);
                }
                s.push(']');
            }
            _ => {}
        }
        if let Some(hint) = &self.tz_hint {
            let _ = write!(s, ", \"time_zone_hint\": \"{}\"", hint);
        }
        if let Some(o) = self.tz_offset {
            let _ = write!(s, ", \"time_zone_offset\": {}", o);
        }
        match &self.repr {
            Repr::Int(_, v) => {
                let _ = write!(s, ", \"timestamp\": {}", v);
            }
            Repr::Float(_, v) => {
                s.push_str(", \"timestamp\": ");
                write_py_float(*v, &mut s);
            }
            _ => {}
        }
        s.push('}');
        out.extend_from_slice(s.as_bytes());
    }
}

fn fat_elements(v: u32) -> [i32; 6] {
    let t = v >> 16;
    [
        1980 + (v >> 9 & 0x7f) as i32,
        (v >> 5 & 0xf) as i32,
        (v & 0x1f) as i32,
        (t >> 11 & 0x1f) as i32,
        (t >> 5 & 0x3f) as i32,
        (t & 0x1f) as i32 * 2,
    ]
}

/// Formats microseconds since the POSIX epoch as ISO 8601 in UTC.
/// Returns false when the year cannot be represented with 4 digits.
pub fn write_iso8601_micros(ts: i64, out: &mut Vec<u8>) -> bool {
    let secs = ts.div_euclid(1_000_000);
    let micros = ts.rem_euclid(1_000_000) as u32;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    if !(1..=9999).contains(&y) {
        return false;
    }
    let mut b = *b"0000-00-00T00:00:00.000000+00:00";
    let mut put = |pos: usize, len: usize, mut v: u32| {
        for i in (0..len).rev() {
            b[pos + i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    };
    put(0, 4, y as u32);
    put(5, 2, m);
    put(8, 2, d);
    put(11, 2, sod / 3600);
    put(14, 2, sod / 60 % 60);
    put(17, 2, sod % 60);
    put(20, 6, micros);
    out.extend_from_slice(&b);
    true
}

/// Parses an ISO 8601 like string with an optional fraction and time zone.
///
/// Accepts both 'T' and ' ' as separator. Fractions of up to 9 digits are kept
/// with the precision of `sub`, one of "s", "ms", "us" or "ns".
pub fn parse_iso8601(s: &str, sub: &str) -> Option<Dt> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = b.get(r)?;
        if !t.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(t).ok()?.parse().ok()
    };
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if b.len() == 10 {
        return Dt::elements(y as i32, mo, d, 0, 0, 0);
    }
    if !matches!(b[10], b'T' | b' ') || b.len() < 19 || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let mut i = 19;
    let mut nanos = 0u32;
    if i < b.len() && matches!(b[i], b'.' | b',') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
        let digits = &b[start..i.min(start + 9)];
        for &c in digits {
            nanos = nanos * 10 + (c - b'0') as u32;
        }
        nanos *= 10u32.pow(9 - digits.len() as u32);
    }
    let mut offset = None;
    if i < b.len() {
        match b[i] {
            b'Z' if i + 1 == b.len() => offset = Some(0),
            c @ (b'+' | b'-') => {
                let oh = num(i + 1..i + 3)? as i32;
                let om = match b.len() - i {
                    3 => 0,
                    5 => num(i + 3..i + 5)? as i32,
                    6 if b[i + 3] == b':' => num(i + 4..i + 6)? as i32,
                    _ => return None,
                };
                let v = oh * 60 + om;
                offset = Some(if c == b'-' { -v } else { v });
            }
            _ => return None,
        }
    }
    let sub = match sub {
        "ms" => Sub::Milli(nanos / 1_000_000),
        "us" => Sub::Micro(nanos / 1000),
        "ns" => Sub::Nano(nanos),
        _ => Sub::None,
    };
    let mut dt = Dt::elements_sub(y as i32, mo, d, h, mi, sec, sub)?;
    dt.tz_offset = offset;
    Some(dt)
}

/// Month number for an English month abbreviation.
pub fn month_number(name: &str) -> Option<u32> {
    let n = name.get(..3)?.to_ascii_lowercase();
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
        .iter()
        .position(|m| *m == n)
        .map(|i| i as u32 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_rounds_half_up() {
        assert_eq!(Dt::filetime(0x01cb3a623d0a17ce).micros(), Some(1281647191546875));
        assert_eq!(Dt::filetime(116_444_736_000_000_005).micros(), Some(1));
        assert_eq!(Dt::filetime(116_444_735_999_999_995).micros(), Some(-1));
    }

    #[test]
    fn cocoa() {
        assert_eq!(Dt::cocoa(395011845.546875).micros(), Some(1373319045546875));
    }

    #[test]
    fn fat() {
        assert_eq!(Dt::fat(0xa8d03d0c).unwrap().micros(), Some(1281647192000000));
    }

    #[test]
    fn civil_round_trip() {
        for days in (-800_000..3_000_000).step_by(37) {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m as i32, d as i32), days);
        }
    }

    #[test]
    fn iso8601_with_offset() {
        let dt = parse_iso8601("2010-08-12T21:06:31.546875+01:00", "us").unwrap();
        assert_eq!(dt.micros(), Some(1281643591546875));
    }
}
