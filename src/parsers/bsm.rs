//! Basic Security Module (BSM) audit logs.

use crate::bytes::{hex, ipv6_full, until_nul, utf8_backslash, Bytes, Truncated};
use crate::datetime::Dt;
use crate::engine::{Ctx, Error, Result};
use crate::value::{EventData, Value};

/// Names of the token types that are supported.
const TOKEN_TYPES: [(u8, &str); 36] = [
    (17, "AUT_OTHER_FILE32"),
    (33, "AUT_DATA"),
    (34, "AUT_IPC"),
    (35, "AUT_PATH"),
    (36, "AUT_SUBJECT32"),
    (38, "AUT_PROCESS32"),
    (39, "AUT_RETURN32"),
    (40, "AUT_TEXT"),
    (41, "AUT_OPAQUE"),
    (42, "AUT_IN_ADDR"),
    (43, "AUT_IP"),
    (44, "AUT_IPORT"),
    (45, "AUT_ARG32"),
    (47, "AUT_SEQ"),
    (50, "AUT_IPC_PERM"),
    (52, "AUT_GROUPS"),
    (59, "AUT_NEWGROUPS"),
    (60, "AUT_EXEC_ARGS"),
    (61, "AUT_EXEC_ENV"),
    (62, "AUT_ATTR32"),
    (82, "AUT_EXIT"),
    (96, "AUT_ZONENAME"),
    (113, "AUT_ARG64"),
    (114, "AUT_RETURN64"),
    (115, "AUT_ATTR64"),
    (117, "AUT_SUBJECT64"),
    (119, "AUT_PROCESS64"),
    (122, "AUT_SUBJECT32_EX"),
    (123, "AUT_PROCESS32_EX"),
    (124, "AUT_SUBJECT64_EX"),
    (125, "AUT_PROCESS64_EX"),
    (126, "AUT_IN_ADDR_EX"),
    (127, "AUT_SOCKET_EX"),
    (128, "AUT_SOCKINET32"),
    (129, "AUT_SOCKINET128"),
    (130, "AUT_SOCKUNIX"),
];

/// Descriptions of the error codes.
const ERRORS: [(u32, &str); 105] = [
    (0, "Success"),
    (1, "Operation not permitted"),
    (2, "No such file or directory"),
    (3, "No such process"),
    (4, "Interrupted system call"),
    (5, "Input/output error"),
    (6, "Device not configured"),
    (7, "Argument list too long"),
    (8, "Exec format error"),
    (9, "Bad file descriptor"),
    (10, "No child processes"),
    (11, "Resource temporarily unavailable"),
    (12, "Cannot allocate memory"),
    (13, "Permission denied"),
    (14, "Bad address"),
    (15, "Block device required"),
    (16, "Device busy"),
    (17, "File exists"),
    (18, "ross-device link"),
    (19, "Operation not supported by device"),
    (20, "Not a directory"),
    (21, "Is a directory"),
    (22, "Invalid argument"),
    (23, "Too many open files in system"),
    (24, "Too many open files"),
    (25, "Inappropriate ioctl for device"),
    (26, "Text file busy"),
    (27, "File too large"),
    (28, "No space left on device"),
    (29, "Illegal seek"),
    (30, "Read-only file system"),
    (31, "Too many links"),
    (32, "Broken pipe"),
    (33, "Numerical argument out of domain"),
    (34, "Result too large"),
    (35, "No message of desired type"),
    (36, "Identifier removed"),
    (45, "Resource deadlock avoided"),
    (46, "No locks available"),
    (47, "Operation canceled"),
    (48, "Operation not supported"),
    (49, "Disc quota exceeded"),
    (66, "Too many levels of remote in path"),
    (67, "Link has been severed"),
    (71, "Protocol error"),
    (74, "Multihop attempted"),
    (77, "Bad message"),
    (78, "File name too long"),
    (79, "Value too large to be stored in data type"),
    (88, "Illegal byte sequence"),
    (89, "Function not implemented"),
    (90, "Too many levels of symbolic links"),
    (91, "Restart syscall"),
    (93, "Directory not empty"),
    (94, "Too many users"),
    (95, "Socket operation on non-socket"),
    (96, "Destination address required"),
    (97, "Message too long"),
    (98, "Protocol wrong type for socket"),
    (99, "Protocol not available"),
    (120, "Protocol not supported"),
    (121, "Socket type not supported"),
    (122, "Operation not supported"),
    (123, "Protocol family not supported"),
    (124, "Address family not supported by protocol family"),
    (125, "Address already in use"),
    (126, "Can't assign requested address"),
    (127, "Network is down"),
    (128, "Network unreachable"),
    (129, "Network dropped connection on reset"),
    (130, "Software caused connection abort"),
    (131, "Connection reset by peer"),
    (132, "No buffer space available"),
    (133, "Socket is already connected"),
    (134, "Socket is not connected"),
    (143, "Can't send after socket shutdown"),
    (144, "Too many references: can't splice"),
    (145, "Operation timed out"),
    (146, "Connection refused"),
    (147, "Host is down"),
    (148, "No route to host"),
    (149, "Operation already in progress"),
    (150, "Operation now in progress"),
    (151, "Stale NFS file handle"),
    (190, "PROCLIM"),
    (191, "BADRPC"),
    (192, "RPCMISMATCH"),
    (193, "PROGUNAVAIL"),
    (194, "PROGMISMATCH"),
    (195, "PROCUNAVAIL"),
    (196, "FTYPE"),
    (197, "AUTH"),
    (198, "NEEDAUTH"),
    (199, "NOATTR"),
    (200, "DOOFUS"),
    (201, "USTRETURN"),
    (202, "NOIOCTL"),
    (203, "DIRIOCTL"),
    (204, "PWROFF"),
    (205, "DEVERR"),
    (206, "BADEXEC"),
    (207, "BADARCH"),
    (208, "SHLIBVERS"),
    (209, "BADMACHO"),
    (210, "POLICY"),
];

/// Names of the address families.
const PROTOCOLS: [(u32, &str); 39] = [
    (0, "UNSPEC"),
    (1, "LOCAL"),
    (2, "INET"),
    (3, "IMPLINK"),
    (4, "PUP"),
    (5, "CHAOS"),
    (6, "NS"),
    (8, "ECMA"),
    (9, "DATAKIT"),
    (10, "CCITT"),
    (11, "SNA"),
    (12, "DECnet"),
    (13, "DLI"),
    (14, "LAT"),
    (15, "HYLINK"),
    (16, "APPLETALK"),
    (19, "OSI"),
    (23, "IPX"),
    (24, "ROUTE"),
    (25, "LINK"),
    (26, "INET6"),
    (27, "KEY"),
    (500, "NETBIOS"),
    (501, "ISO"),
    (502, "XTP"),
    (503, "COIP"),
    (504, "CNT"),
    (505, "RTIP"),
    (506, "SIP"),
    (507, "PIP"),
    (508, "ISDN"),
    (509, "E164"),
    (510, "NATM"),
    (511, "ATM"),
    (512, "NETGRAPH"),
    (513, "SLOW"),
    (514, "CLUSTER"),
    (515, "ARP"),
    (516, "BLUETOOTH"),
];

fn find<K: PartialEq + Copy>(table: &[(K, &'static str)], key: K) -> &'static str {
    table.iter().find(|(value, _)| *value == key).map_or("UNKNOWN", |(_, name)| name)
}

const HEADER32: u8 = 0x14;
const HEADER32_EX: u8 = 0x15;
const HEADER64: u8 = 0x74;
const HEADER64_EX: u8 = 0x79;
const TRAILER: u8 = 0x13;

struct Header {
    record_size: usize,
    event_type: u16,
    time: Dt,
    /// Offset of the first token.
    end: usize,
}

fn read_header(data: &[u8], offset: usize) -> Option<Header> {
    let token_type = data.byte(offset).ok()?;
    if !matches!(token_type, HEADER32 | HEADER32_EX | HEADER64 | HEADER64_EX) || data.byte(offset + 5).ok()? != 11 {
        return None;
    }
    let mut end = offset + 10;
    if matches!(token_type, HEADER32_EX | HEADER64_EX) {
        end += 4 + data.u32be(end).ok()? as usize;
    }
    let (seconds, microseconds) = if matches!(token_type, HEADER32 | HEADER32_EX) {
        end += 8;
        (data.u32be(end - 8).ok()? as i128, data.u32be(end - 4).ok()? as i128)
    } else {
        end += 16;
        (data.u64be(end - 16).ok()? as i128, data.u64be(end - 8).ok()? as i128)
    };
    Some(Header {
        record_size: data.u32be(offset + 1).ok()? as usize,
        event_type: data.u16be(offset + 6).ok()?,
        time: Dt::posix_us(seconds * 1_000_000 + microseconds),
        end,
    })
}

/// Reads the values of a token in order.
struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, size: usize) -> std::result::Result<&'a [u8], Truncated> {
        let value = self.data.at(self.offset, size)?;
        self.offset += size;
        Ok(value)
    }

    fn unsigned(&mut self, size: usize) -> std::result::Result<u64, Truncated> {
        Ok(self.bytes(size)?.iter().fold(0, |value, byte| value << 8 | *byte as u64))
    }

    fn signed(&mut self) -> std::result::Result<i64, Truncated> {
        Ok(self.unsigned(4)? as i32 as i64)
    }

    /// Reads text that is preceded by its size.
    fn text(&mut self) -> std::result::Result<String, Truncated> {
        let size = self.unsigned(2)? as usize;
        Ok(utf8_backslash(self.bytes(size)?).trim_end_matches('\0').to_owned())
    }

    /// Reads text up to the end-of-string character.
    fn string(&mut self) -> std::result::Result<String, Truncated> {
        let text = until_nul(self.data.tail(self.offset));
        self.offset += text.len();
        self.bytes(1)?;
        Ok(utf8_backslash(text))
    }

    fn address(&mut self, size: usize) -> std::result::Result<Option<String>, Truncated> {
        let address = self.bytes(size)?;
        Ok(match size {
            4 => Some(address.iter().map(u8::to_string).collect::<Vec<_>>().join(".")),
            16 => Some(ipv6_full(&address.array(0)?)),
            _ => None,
        })
    }
}

type Values = Vec<(&'static str, Value)>;

/// Reads the values of a token, `None` if the type is not supported.
fn read_token(token_type: u8, reader: &mut Reader) -> std::result::Result<Option<Values>, Truncated> {
    let is_64bit = matches!(token_type, 0x71 | 0x73 | 0x75 | 0x77 | 0x7c | 0x7d);
    let size = if is_64bit { 8 } else { 4 };
    let values: Values = match token_type {
        0x11 => {
            let (seconds, microseconds) = (reader.unsigned(4)? as i64, reader.unsigned(4)? as i64);
            let mut time = Vec::new();
            crate::datetime::write_iso8601_micros(seconds * 1_000_000 + microseconds, &mut time);
            let time = String::from_utf8_lossy(&time[..26]).replace('T', " ");
            vec![("string", reader.text()?.into()), ("timestamp", time.into())]
        }
        0x21 => {
            let format = reader.unsigned(1)?;
            reader.unsigned(1)?;
            let count = reader.unsigned(1)? as usize;
            let data = reader.bytes(count)?;
            let name = ["Binary", "Octal", "Decimal", "Hexadecimal", "String"].get(format as usize).unwrap_or(&"UNKNOWN");
            let data = if format == 4 { utf8_backslash(until_nul(data)) } else { hex(data) };
            vec![("format", (*name).into()), ("data", data.into())]
        }
        0x22 => vec![("object_type", reader.unsigned(1)?.into()), ("object_id", reader.unsigned(4)?.into())],
        0x23 => vec![("path", reader.text()?.into())],
        0x24 | 0x26 | 0x75 | 0x77 | 0x7a..=0x7d => {
            let names = ["aid", "euid", "egid", "uid", "gid"];
            let mut values: Values = Vec::with_capacity(9);
            for name in names {
                values.push((name, reader.signed()?.into()));
            }
            values.push(("pid", reader.unsigned(4)?.into()));
            values.push(("session_id", reader.unsigned(4)?.into()));
            values.push(("terminal_port", reader.unsigned(size)?.into()));
            let address_size = if token_type >= 0x7a { reader.unsigned(4)? as usize } else { 4 };
            let address = reader.address(address_size)?;
            values.push(("terminal_ip", address.unwrap_or_else(|| "unknown".to_owned()).into()));
            values
        }
        0x27 | 0x52 | 0x72 => {
            let status = reader.unsigned(if token_type == 0x52 { 4 } else { 1 })?;
            let value = if token_type == 0x72 { reader.unsigned(8)? as i64 } else { reader.signed()? };
            let error = find(&ERRORS, status as u32);
            vec![("error", error.into()), ("token_status", status.into()), ("call_status", value.into())]
        }
        0x28 => vec![("text", reader.text()?.into())],
        0x29 => {
            let size = reader.unsigned(2)? as usize;
            vec![("data", hex(reader.bytes(size)?).into())]
        }
        0x2a => vec![("ip", reader.address(4)?.into())],
        0x2b => vec![("IPv4_Header", hex(reader.bytes(20)?).into())],
        0x2c => vec![("port_number", reader.unsigned(2)?.into())],
        0x2d | 0x71 => {
            let (index, name) = (reader.unsigned(1)?, reader.unsigned(size)?);
            vec![("string", reader.text()?.into()), ("num_arg", index.into()), ("is", name.into())]
        }
        0x2f => vec![("sequence_number", reader.unsigned(4)?.into())],
        0x32 => {
            let mut values: Values = Vec::with_capacity(5);
            for name in ["user_id", "group_id", "creator_user_id", "creator_group_id"] {
                values.push((name, reader.unsigned(4)?.into()));
            }
            reader.unsigned(2)?;
            values.push(("access", reader.unsigned(2)?.into()));
            reader.bytes(8)?;
            values
        }
        0x34 | 0x3b => {
            let count = reader.unsigned(4)?;
            let groups = (0..count).map(|_| Ok(reader.unsigned(4)?.to_string()));
            let groups = groups.collect::<std::result::Result<Vec<_>, Truncated>>()?;
            vec![("number_of_groups", count.into()), ("groups", groups.join(", ").into())]
        }
        0x3c | 0x3d => {
            let count = reader.unsigned(4)?;
            let strings = (0..count).map(|_| reader.string()).collect::<std::result::Result<Vec<_>, Truncated>>()?;
            vec![("number_of_strings", count.into()), ("strings", strings.join(", ").into())]
        }
        0x3e | 0x73 => {
            reader.unsigned(2)?;
            vec![
                ("mode", reader.unsigned(2)?.into()),
                ("uid", reader.signed()?.into()),
                ("gid", reader.signed()?.into()),
                ("system_id", reader.unsigned(4)?.into()),
                ("node_id", reader.unsigned(8)?.into()),
                ("device", reader.unsigned(size)?.into()),
            ]
        }
        0x60 => vec![("name", reader.text()?.into())],
        0x7e => {
            let family = reader.unsigned(4)?;
            let data = reader.bytes(16)?;
            let mut address = Reader { data, offset: 0 };
            let address = if matches!(family, 4 | 16) { address.address(family as usize)? } else { None };
            let protocol = find(&PROTOCOLS, family as u32);
            vec![("protocols", protocol.into()), ("net_type", family.into()), ("address", address.into())]
        }
        0x7f => {
            reader.unsigned(4)?;
            let size = reader.unsigned(2)? as usize;
            let (from_port, from) = (reader.unsigned(2)?, reader.address(size)?);
            let (to_port, to) = (reader.unsigned(2)?, reader.address(size)?);
            vec![("from", from.into()), ("from_port", from_port.into()), ("to", to.into()), ("to_port", to_port.into())]
        }
        0x80 | 0x81 => {
            let (family, port) = (reader.unsigned(2)?, reader.unsigned(2)?);
            let address = reader.address(if token_type == 0x80 { 4 } else { 16 })?;
            vec![
                ("protocols", find(&PROTOCOLS, family as u32).into()),
                ("family", family.into()),
                ("port", port.into()),
                ("address", address.into()),
            ]
        }
        0x82 => {
            let family = reader.unsigned(2)?;
            let protocol = find(&PROTOCOLS, family as u32);
            vec![("protocols", protocol.into()), ("family", family.into()), ("path", reader.string()?.into())]
        }
        _ => return Ok(None),
    };
    Ok(Some(values))
}

/// Reads a record and returns its size.
fn parse_record(ctx: &Ctx, offset: usize) -> std::result::Result<usize, String> {
    let header = read_header(ctx.data, offset).ok_or("unsupported header token")?;
    let mut reader = Reader { data: ctx.data, offset: header.end };
    let mut tokens = Vec::new();
    let mut return_value = None;
    loop {
        if reader.offset >= offset + header.record_size {
            return Err("missing trailer token".to_owned());
        }
        let token_offset = reader.offset;
        let token_type = reader.unsigned(1)? as u8;
        if token_type == TRAILER {
            if reader.unsigned(2)? != 0xb105 || reader.unsigned(4)? as usize != header.record_size {
                return Err("mismatch of event record trailer record size".to_owned());
            }
            break;
        }
        let Some(values) = read_token(token_type, &mut reader)? else {
            return Err(format!("unsupported token type: 0x{:02x} at offset: 0x{:08x}", token_type, token_offset));
        };
        let token = Value::Map(vec![(find(&TOKEN_TYPES, token_type), Value::Map(values.clone()))]);
        if matches!(token_type, 0x27 | 0x72) {
            let text = |index: usize| values[index].1.to_py_string();
            return_value =
                Some(format!("{{'error': '{}', 'token_status': {}, 'call_status': {}}}", text(0), text(1), text(2)));
        }
        tokens.push(token);
    }
    let event = EventData::new("bsm:entry")
        .with("event_type", header.event_type)
        .with("extra_tokens", tokens)
        .with("offset", offset)
        .with("record_length", header.record_size)
        .with("return_value", return_value)
        .with("written_time", header.time);
    ctx.emit("bsm_log", event);
    Ok(reader.offset - offset)
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    if read_header(ctx.data, 0).is_none() {
        return Err(Error::WrongParser);
    }
    let mut offset = 0;
    while offset < ctx.data.len() {
        match parse_record(ctx, offset) {
            Ok(size) => offset += size,
            Err(_) if offset == 0 => return Err(Error::WrongParser),
            Err(error) => {
                ctx.warn("bsm_log", format_args!("unable to parse record at offset: 0x{:08x} with error: {}", offset, error));
                let is_record = |offset: usize| {
                    let next = read_header(ctx.data, offset).map(|header| offset + header.record_size);
                    next.filter(|next| *next > offset && (*next == ctx.data.len() || read_header(ctx.data, *next).is_some()))
                };
                // Skips the record if its size is valid, and searches for the next record otherwise.
                let next = is_record(offset).or_else(|| (offset + 1..ctx.data.len()).find(|next| is_record(*next).is_some()));
                offset = next.unwrap_or(ctx.data.len());
            }
        }
    }
    Ok(())
}
