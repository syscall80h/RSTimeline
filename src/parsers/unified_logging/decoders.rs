//! Format strings of the unified logs and the decoders of their values.

use std::sync::LazyLock;

use base64::Engine;
use regex::Regex;

use crate::bytes::{guid_be, ipv6_full, until_nul, Bytes, Truncated};

const UNSUPPORTED: &str = "<decode: unsupported value>";

/// Descriptions of the Darwin system error codes.
const ERRNO: [(u32, &str); 107] = [
    (0, "Success"),
    (1, "Operation not permitted"),
    (2, "No such file or directory"),
    (3, "No such process"),
    (4, "Interrupted system call"),
    (5, "Input/Output error"),
    (6, "Device not configured"),
    (7, "Argument list too long"),
    (8, "Exec format error"),
    (9, "Bad file descriptor"),
    (10, "No child processes"),
    (11, "Resource deadlock avoided"),
    (12, "Cannot allocate memory"),
    (13, "Permission denied"),
    (14, "Bad address"),
    (15, "Block device required"),
    (16, "Device / Resource busy"),
    (17, "File exists"),
    (18, "Cross-device link"),
    (19, "Operation not supported by device"),
    (20, "Not a directory"),
    (21, "Is a directory"),
    (22, "Invalid argument"),
    (23, "Too many open files in system"),
    (24, "Too many open files"),
    (25, "Inappropriate ioctl for devices"),
    (26, "Text file busy"),
    (27, "File too large"),
    (28, "No space left on device"),
    (29, "Illegal seek"),
    (30, "Read-only filesystem"),
    (31, "Too many links"),
    (32, "Broken pipe"),
    (33, "Numerical argument out of domain"),
    (34, "Result too large"),
    (35, "Resource temporarily unavailable, operation would block"),
    (36, "Operation now in progress"),
    (37, "Operation already in progress"),
    (38, "Socket operation on non-socket"),
    (39, "Destination address required"),
    (40, "Message too long"),
    (41, "Protocol wrong type for socket"),
    (42, "Protocol not available"),
    (43, "Protocol not supported"),
    (44, "Socket type not supported"),
    (45, "Operation not supported, Operation not supported on socket"),
    (46, "Protocol family not supported"),
    (47, "Address family not supported by protocol family"),
    (48, "Address already in use"),
    (49, "Can't assign requested address"),
    (50, "Network is down"),
    (51, "Network is unreachable"),
    (52, "Network dropped connection on reset"),
    (53, "Software caused connection abort"),
    (54, "Connection reset by peer"),
    (55, "No buffer space available"),
    (56, "Socket is already connected"),
    (57, "Socket is not connected"),
    (58, "Can't send after socket shutdown"),
    (59, "Too many references: can't splice"),
    (60, "Operation timed out"),
    (61, "Connection refused"),
    (62, "Too many levels of symbolic links"),
    (63, "File name too long"),
    (64, "Host is down"),
    (65, "No route to host"),
    (66, "Directory not empty"),
    (67, "Too many processes"),
    (68, "Too many users"),
    (69, "Disc quota exceeded"),
    (70, "Stale NFS file handle"),
    (71, "Too many levels of remote in path"),
    (72, "RPC struct is bad"),
    (73, "RPC version wrong"),
    (74, "RPC prog. not avail"),
    (75, "Program version wrong"),
    (76, "Bad procedure for program"),
    (77, "No locks available"),
    (78, "Function not implemented"),
    (79, "Inappropriate file type or format"),
    (80, "Authentication error"),
    (81, "Need authenticator"),
    (82, "Device power is off"),
    (83, "Device error, e.g. paper out"),
    (84, "Value too large to be stored in data type"),
    (85, "Bad executable"),
    (86, "Bad CPU type in executable"),
    (87, "Shared library version mismatch"),
    (88, "Malformed Macho file"),
    (89, "Operation canceled"),
    (90, "Identifier removed"),
    (91, "No message of desired type"),
    (92, "Illegal byte sequence"),
    (93, "Attribute not found"),
    (94, "Bad message"),
    (95, "Reserved"),
    (96, "No message available on STREAM"),
    (97, "Reserved"),
    (98, "No STREAM resources"),
    (99, "Not a STREAM"),
    (100, "Protocol error"),
    (101, "STREAM ioctl timeout"),
    (102, "Operation not supported on socket"),
    (103, "No such policy registered"),
    (104, "State not recoverable"),
    (105, "Previous owner died"),
    (106, "Interface output queue is full, Must be equal largest errno"),
];

/// Authorization to use the location services.
const AUTHORIZATION_STATUS: [(u32, &str); 5] = [
    (0, "Not Determined"),
    (1, "Restricted"),
    (2, "Denied"),
    (3, "Authorized Always"),
    (4, "Authorized When In Use"),
];

/// Names of the SQLite result codes.
const SQLITE_RESULTS: [(u32, &str); 32] = [
    (0, "SQLITE_OK"),
    (1, "SQLITE_ERROR"),
    (2, "SQLITE_INTERNAL"),
    (3, "SQLITE_PERM"),
    (4, "SQLITE_ABORT"),
    (5, "SQLITE_BUSY"),
    (6, "SQLITE_LOCKED"),
    (7, "SQLITE_NOMEM"),
    (8, "SQLITE_READONLY"),
    (9, "SQLITE_INTERRUPT"),
    (10, "SQLITE_IOERR"),
    (11, "SQLITE_CORRUPT"),
    (12, "SQLITE_NOTFOUND"),
    (13, "SQLITE_FULL"),
    (14, "SQLITE_CANTOPEN"),
    (15, "SQLITE_PROTOCOL"),
    (16, "SQLITE_EMPTY"),
    (17, "SQLITE_SCHEMA"),
    (18, "SQLITE_TOOBIG"),
    (19, "SQLITE_CONSTRAINT"),
    (20, "SQLITE_MISMATCH"),
    (21, "SQLITE_MISUSE"),
    (22, "SQLITE_NOLFS"),
    (23, "SQLITE_AUTH"),
    (24, "SQLITE_FORMAT"),
    (25, "SQLITE_RANGE"),
    (26, "SQLITE_NOTADB"),
    (27, "SQLITE_NOTICE"),
    (28, "SQLITE_WARNING"),
    (100, "SQLITE_ROW"),
    (101, "SQLITE_DONE"),
    (266, "SQLITE IO ERR READ"),
];

/// Names of the DNS operations.
const DNS_OPERATIONS: [(u32, &str); 7] = [
    (0, "Query"),
    (1, "IQuery"),
    (2, "Status"),
    (3, "Unassigned"),
    (4, "Notify"),
    (5, "Update"),
    (6, "DSO"),
];

/// Names of the DNS response codes.
const DNS_RESPONSE_CODES: [(u32, &str); 12] = [
    (0, "NoError"),
    (1, "FormErr"),
    (2, "ServFail"),
    (3, "NXDomain"),
    (4, "NotImp"),
    (5, "Refused"),
    (6, "YXDomain"),
    (7, "YXRRSet"),
    (8, "NXRRSet"),
    (9, "NotAuth"),
    (10, "NotZone"),
    (11, "DSOTypeNI"),
];

/// Names of the protocols used for DNS.
const DNS_PROTOCOLS: [(u32, &str); 3] = [
    (1, "UDP"),
    (2, "TCP"),
    (4, "HTTPS"),
];

/// Reasons of a negative DNS response.
const DNS_REASONS: [(u32, &str); 5] = [
    (1, "no-data"),
    (2, "nxdomain"),
    (3, "query-suppressed"),
    (4, "no-dns-service"),
    (5, "server error"),
];

/// Names of the DNS resource record types.
const DNS_RECORD_TYPES: [(u32, &str); 47] = [
    (1, "A"),
    (2, "NS"),
    (5, "CNAME"),
    (6, "SOA"),
    (12, "PTR"),
    (13, "HINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (24, "SIG"),
    (25, "KEY"),
    (28, "AAAA"),
    (29, "LOC"),
    (33, "SRV"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (39, "DNAME"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (55, "HIP"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (108, "EUI48"),
    (109, "EUI64"),
    (249, "TKEY"),
    (250, "TSIG"),
    (256, "URI"),
    (257, "CAA"),
    (32768, "TA"),
    (32769, "DLV"),
];

/// Names of the Open Directory error codes.
const OPEN_DIRECTORY_ERRORS: [(u32, &str); 64] = [
    (0, "ODNoError"),
    (2, "Not Found"),
    (1000, "ODErrorSessionLocalOnlyDaemonInUse"),
    (1001, "ODErrorSessionNormalDaemonInUse"),
    (1002, "ODErrorSessionDaemonNotRunning"),
    (1003, "ODErrorSessionDaemonRefused"),
    (1100, "ODErrorSessionProxyCommunicationError"),
    (1101, "ODErrorSessionProxyVersionMismatch"),
    (1102, "ODErrorSessionProxyIPUnreachable"),
    (1103, "ODErrorSessionProxyUnknownHost"),
    (2000, "ODErrorNodeUnknownName"),
    (2001, "ODErrorNodeUnknownType"),
    (2002, "ODErrorNodeDisabled"),
    (2100, "ODErrorNodeConnectionFailed"),
    (2200, "ODErrorNodeUnknownHost"),
    (3000, "ODErrorQuerySynchronize"),
    (3100, "ODErrorQueryInvalidMatchType"),
    (3101, "ODErrorQueryUnsupportedMatchType"),
    (3102, "ODErrorQueryTimeout"),
    (4000, "ODErrorRecordReadOnlyNode"),
    (4001, "ODErrorRecordPermissionError"),
    (4100, "ODErrorRecordParameterError"),
    (4101, "ODErrorRecordInvalidType"),
    (4102, "ODErrorRecordAlreadyExists"),
    (4103, "ODErrorRecordTypeDisabled"),
    (4104, "ODErrorRecordNoLongerExists"),
    (4200, "ODErrorRecordAttributeUnknownType"),
    (4201, "ODErrorRecordAttributeNotFound"),
    (4202, "ODErrorRecordAttributeValueSchemaError"),
    (4203, "ODErrorRecordAttributeValueNotFound"),
    (5000, "ODErrorCredentialsInvalid"),
    (5001, "ODErrorCredentialsInvalidComputer"),
    (5100, "ODErrorCredentialsMethodNotSupported"),
    (5101, "ODErrorCredentialsNotAuthorized"),
    (5102, "ODErrorCredentialsParameterError"),
    (5103, "ODErrorCredentialsOperationFailed"),
    (5200, "ODErrorCredentialsServerUnreachable"),
    (5201, "ODErrorCredentialsServerNotFound"),
    (5202, "ODErrorCredentialsServerError"),
    (5203, "ODErrorCredentialsServerTimeout"),
    (5204, "ODErrorCredentialsContactPrimary"),
    (5205, "ODErrorCredentialsServerCommunicationError"),
    (5300, "ODErrorCredentialsAccountNotFound"),
    (5301, "ODErrorCredentialsAccountDisabled"),
    (5302, "ODErrorCredentialsAccountExpired"),
    (5303, "ODErrorCredentialsAccountInactive"),
    (5304, "ODErrorCredentialsAccountTemporarilyLocked"),
    (5305, "ODErrorCredentialsAccountLocked"),
    (5400, "ODErrorCredentialsPasswordExpired"),
    (5401, "ODErrorCredentialsPasswordChangeRequired"),
    (5402, "ODErrorCredentialsPasswordQualityFailed"),
    (5403, "ODErrorCredentialsPasswordTooShort"),
    (5404, "ODErrorCredentialsPasswordTooLong"),
    (5405, "ODErrorCredentialsPasswordNeedsLetter"),
    (5406, "ODErrorCredentialsPasswordNeedsDigit"),
    (5407, "ODErrorCredentialsPasswordChangeTooSoon"),
    (5408, "ODErrorCredentialsPasswordUnrecoverable"),
    (5500, "ODErrorCredentialsInvalidLogonHours"),
    (6000, "ODErrorPolicyUnsupported"),
    (6001, "ODErrorPolicyOutOfRange"),
    (10000, "ODErrorPluginOperationNotSupported"),
    (10001, "ODErrorPluginError"),
    (10002, "ODErrorDaemonError"),
    (10003, "ODErrorPluginOperationTimeout"),
];

/// Names of the types of an Open Directory member.
const MEMBERSHIP_TYPES: [(u32, &str); 11] = [
    (0, "UID"),
    (1, "GID"),
    (3, "SID"),
    (4, "Username"),
    (5, "Groupname"),
    (6, "UUID"),
    (7, "GROUP NFS"),
    (8, "USER NFS"),
    (10, "GSS EXPORT NAME"),
    (11, "X509 DN"),
    (12, "KERBEROS"),
];

/// Conversion of a value in a format string, such as "%-10s".
struct Operator {
    /// Name of the decoder, `None` if the conversion is not supported.
    decoder: Option<String>,
    flags: String,
    width: usize,
    precision: Option<usize>,
    specifier: char,
}

enum Segment {
    Text(String),
    Value(Operator),
}

/// Parsed format string.
pub struct FormatString {
    segments: Vec<Segment>,
}

impl FormatString {
    pub fn parse(text: &str) -> FormatString {
        static OPERATOR: LazyLock<Regex> = LazyLock::new(|| {
            let expression = concat!(
                r"%(?:\{([^\}]{1,128})\})?([-+0 #]{0,5})([0-9]+|[*])?(\.(?:|[0-9]+|[*]))?",
                r"(?:h|hh|j|l|ll|L|t|q|z)?([@aAcCdDeEfFgGimnoOpPsSuUxX])|%%"
            );
            Regex::new(expression).unwrap()
        });
        let mut segments = Vec::new();
        let mut end = 0;
        for captures in OPERATOR.captures_iter(text) {
            let range = captures.get(0).unwrap().range();
            if range.start > end {
                segments.push(Segment::Text(text[end..range.start].to_owned()));
            }
            end = range.end;
            let group = |index: usize| captures.get(index).map_or("", |group| group.as_str());
            let Some(specifier) = group(5).chars().next() else {
                segments.push(Segment::Text("%".to_owned()));
                continue;
            };
            let is_decoder = |name: &&str| {
                let ignored = ["", "bluetooth:OI_STATUS", "private", "public", "sensitive", "xcode:size-in-bytes"];
                !ignored.contains(name) && !name.starts_with("name=")
            };
            let decoder = group(1).split(',').map(str::trim).find(is_decoder).or(match specifier {
                'a' | 'A' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G' => Some("internal:f"),
                'd' | 'D' | 'i' => Some("internal:i"),
                'm' => Some("internal:m"),
                '@' | 'P' | 's' => Some("internal:s"),
                'c' | 'o' | 'O' | 'p' | 'u' | 'U' | 'x' | 'X' => Some("internal:u"),
                _ => None,
            });
            segments.push(Segment::Value(Operator {
                decoder: decoder.map(str::to_owned),
                flags: group(2).to_owned(),
                width: group(3).parse().unwrap_or(0),
                precision: match group(4) {
                    "" | ".*" => None,
                    precision => Some(precision[1..].parse().unwrap_or(0)),
                },
                specifier,
            }));
        }
        if end < text.len() {
            segments.push(Segment::Text(text[end..].to_owned()));
        }
        FormatString { segments }
    }

    /// Formats a message, where a private value without data is `None`.
    pub fn format<'a>(&self, values: impl IntoIterator<Item = Option<&'a [u8]>>) -> String {
        let mut values = values.into_iter();
        let mut message = String::new();
        for segment in &self.segments {
            match segment {
                Segment::Text(text) => message.push_str(text),
                Segment::Value(operator) => match values.next() {
                    Some(Some(value)) => message.push_str(&operator.decode(value)),
                    Some(None) => message.push_str("<private>"),
                    None => message.push_str("<decode: missing data>"),
                },
            }
        }
        message
    }
}

fn pad(text: String, width: usize, align_left: bool) -> String {
    if align_left {
        format!("{:<width$}", text)
    } else {
        format!("{:>width$}", text)
    }
}

/// Formats a float with the shortest of the fixed and scientific notations, such as "%g".
fn format_general(value: f64, precision: usize, keep_zeros: bool) -> String {
    let precision = precision.max(1);
    let scientific = format!("{:.*e}", precision - 1, value);
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let trim = |text: &str| match text.contains('.') && !keep_zeros {
        true => text.trim_end_matches('0').trim_end_matches('.').to_owned(),
        false => text.to_owned(),
    };
    if (-4..precision as i32).contains(&exponent) {
        trim(&format!("{:.*}", (precision as i32 - 1 - exponent) as usize, value))
    } else {
        format!("{}e{}{:02}", trim(mantissa), if exponent < 0 { '-' } else { '+' }, exponent.abs())
    }
}

impl Operator {
    fn has_flag(&self, flag: char) -> bool {
        self.flags.contains(flag)
    }

    fn format_number(&self, is_negative: bool, prefix: &str, digits: String, align_left: bool) -> String {
        let sign = match is_negative {
            true => "-",
            false if self.has_flag('+') => "+",
            false if self.has_flag(' ') => " ",
            false => "",
        };
        let zeros = match self.has_flag('0') && !align_left {
            true => self.width.saturating_sub(sign.len() + prefix.len() + digits.len()),
            false => 0,
        };
        pad(format!("{}{}{}{}", sign, prefix, "0".repeat(zeros), digits), self.width, align_left)
    }

    fn format_integer(&self, value: i128) -> String {
        let digits = value.unsigned_abs();
        let is_alternate = self.has_flag('#');
        let (prefix, digits) = match self.specifier {
            'c' | 'C' => return char::from_u32(value as u32).map_or_else(|| UNSUPPORTED.to_owned(), String::from),
            'o' | 'O' => (if is_alternate { "0o" } else { "" }, format!("{:o}", digits)),
            'x' | 'p' => (if is_alternate { "0x" } else { "" }, format!("{:x}", digits)),
            'X' => (if is_alternate { "0X" } else { "" }, format!("{:X}", digits)),
            _ => ("", digits.to_string()),
        };
        // A precision is only used to pad with zeros.
        let padded;
        let operator = if self.specifier == 'd' && self.width > 0 && self.precision.is_some() {
            padded = Operator { decoder: None, flags: "0".to_owned(), ..*self };
            &padded
        } else {
            self
        };
        let text = operator.format_number(value < 0, prefix, digits, operator.has_flag('-'));
        if self.specifier == 'p' { format!("0x{}", text) } else { text }
    }

    fn format_float(&self, value: f64) -> String {
        let precision = self.precision.unwrap_or(6);
        let absolute = value.abs();
        let digits = if value.is_finite() {
            match self.specifier {
                'e' | 'E' => {
                    let text = format!("{:.*e}", precision, absolute);
                    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
                    let exponent: i32 = exponent.parse().unwrap_or(0);
                    format!("{}e{}{:02}", mantissa, if exponent < 0 { '-' } else { '+' }, exponent.abs())
                }
                'g' | 'G' => format_general(absolute, precision, self.has_flag('#')),
                _ => format!("{:.*}", precision, absolute),
            }
        } else {
            (if value.is_nan() { "nan" } else { "inf" }).to_owned()
        };
        let digits = if matches!(self.specifier, 'E' | 'F' | 'G') { digits.to_uppercase() } else { digits };
        self.format_number(value.is_sign_negative() && !value.is_nan(), "", digits, false)
    }

    fn format_text(&self, text: &str) -> String {
        let text = match self.precision {
            Some(precision) if precision > 0 && self.specifier != 'P' => text.chars().take(precision).collect(),
            _ => text.to_owned(),
        };
        pad(text, self.width, self.has_flag('-'))
    }

    /// Formats a value according to the specifier.
    fn format_attribute(&self, value: &[u8]) -> Option<String> {
        if value.is_empty() {
            return Some(String::new());
        }
        match self.specifier {
            'a' | 'A' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G' => {
                let value = read_float(value)?;
                let sign = if value.is_sign_negative() { "-" } else { "" };
                Some(format!("{}{}", sign, format_general(value.abs(), 16, false)))
            }
            'c' | 'C' | 'o' | 'O' | 'p' | 'u' | 'U' | 'x' | 'X' => Some(self.format_integer(read_unsigned(value)? as i128)),
            'd' | 'D' | 'i' | 'm' => Some(self.format_integer(read_signed(value)? as i128)),
            '@' | 's' | 'S' => Some(self.format_text(read_text(value)?)),
            _ => None,
        }
    }

    fn decode(&self, value: &[u8]) -> String {
        let Some(decoder) = &self.decoder else { return "<decode: missing decoder>".to_owned() };
        let text = match decoder.as_str() {
            "internal:f" => read_float(value).map(|value| self.format_float(value)),
            "internal:i" => read_signed(value).map(|value| self.format_integer(value as i128)),
            "internal:s" if value.is_empty() => Some("(null)".to_owned()),
            "internal:s" => read_text(value).map(|text| self.format_text(text)),
            "internal:u" => read_unsigned(value).map(|value| match value {
                0 if self.flags == "#" && self.specifier == 'x' => "0".to_owned(),
                _ => self.format_integer(value as i128),
            }),
            "signpost.description:attribute" => {
                let text = self.format_attribute(value).unwrap_or_else(|| UNSUPPORTED.to_owned());
                Some(format!("__##__signpost.description#____#attribute#_##_#{}##__##", text))
            }
            "signpost.telemetry:number1" | "signpost.telemetry:number2" | "signpost.telemetry:number3" => {
                let text = self.format_attribute(value).unwrap_or_else(|| UNSUPPORTED.to_owned());
                let name = &decoder["signpost.telemetry:".len()..];
                Some(format!("__##__signpost.telemetry#____#{}#_##_#{}##__##", name, text))
            }
            _ => return decode_value(decoder, value),
        };
        text.unwrap_or_else(|| UNSUPPORTED.to_owned())
    }
}

fn read_unsigned(value: &[u8]) -> Option<u64> {
    matches!(value.len(), 1 | 2 | 4 | 8).then(|| value.iter().rev().fold(0, |value, byte| value << 8 | *byte as u64))
}

fn read_signed(value: &[u8]) -> Option<i64> {
    let unused_bits = 64 - value.len() * 8 % 64;
    Some((read_unsigned(value)? << (unused_bits % 64)) as i64 >> (unused_bits % 64))
}

fn read_float(value: &[u8]) -> Option<f64> {
    match value.len() {
        4 => value.f32(0).ok().map(f64::from),
        8 => value.f64(0).ok(),
        _ => None,
    }
}

fn read_text(value: &[u8]) -> Option<&str> {
    Some(std::str::from_utf8(value).ok()?.trim_end_matches('\0'))
}

fn find(table: &[(u32, &'static str)], key: u32) -> Option<&'static str> {
    table.iter().find(|(value, _)| *value == key).map(|(_, name)| *name)
}

/// Decodes a 32-bit value with a name.
fn read_name(table: &[(u32, &'static str)], value: &[u8]) -> Option<String> {
    let value = u32::from_le_bytes(value.try_into().ok()?);
    Some(find(table, value).map_or_else(|| format!("<decode: unknown value: {}>", value), str::to_owned))
}

fn error_description(value: u32) -> String {
    find(&ERRNO, value).map_or_else(|| format!("UNKNOWN: {}", value), str::to_owned)
}

fn format_file_mode(mode: u32) -> String {
    let file_type = match mode & 0xf000 {
        0x1000 => 'p',
        0x2000 => 'c',
        0x4000 => 'd',
        0x6000 => 'b',
        0xa000 => 'l',
        0xc000 => 's',
        _ => '-',
    };
    let permissions = "rwxrwxrwx".chars().enumerate();
    let permissions = permissions.map(|(index, name)| if mode & (0x100 >> index) != 0 { name } else { '-' });
    std::iter::once(file_type).chain(permissions).collect()
}

fn format_ipv4(address: &[u8]) -> Option<String> {
    let address: [u8; 4] = address.try_into().ok()?;
    Some(std::net::Ipv4Addr::from(address).to_string())
}

fn format_socket_address(value: &[u8]) -> Option<String> {
    match (value.len(), value.get(1)) {
        (0, _) => Some("<NULL>".to_owned()),
        (16, Some(2)) => format_ipv4(&value[4..8]),
        (28, Some(30)) => {
            let address = ipv6_full(value[8..24].try_into().ok()?);
            let groups: Vec<&str> = address.split(':').map(|group| if group == "0000" { "" } else { group }).collect();
            let address = groups.join(":");
            Some(if address == ":::::::" { "::".to_owned() } else { address })
        }
        _ => None,
    }
}

fn format_dns_flags(flags: u16) -> String {
    let names = [(0x400, "AA"), (0x200, "TC"), (0x100, "RD"), (0x80, "RA"), (0x20, "AD"), (0x10, "CD")];
    let names: Vec<&str> = names.into_iter().filter(|(flag, _)| flags & flag != 0).map(|(_, name)| name).collect();
    let direction = if flags & 0x8000 != 0 { 'R' } else { 'Q' };
    let operation = find(&DNS_OPERATIONS, (flags >> 11 & 15) as u32).unwrap_or("?");
    let response_code = find(&DNS_RESPONSE_CODES, (flags & 15) as u32).unwrap_or("?");
    format!("{}/{}, {}, {}", direction, operation, names.join(", "), response_code)
}

fn format_membership(value: &[u8]) -> std::result::Result<String, Truncated> {
    let member_type = value.byte(0)?;
    let kind = match member_type {
        35 | 36 | 160 | 163 | 164 => "user",
        68 | 195 => "group",
        _ => return Ok(format!("ERROR: unsupported type: 0x{:02x}", member_type)),
    };
    let text = |offset: usize| String::from_utf8_lossy(until_nul(value.tail(offset))).into_owned();
    Ok(if matches!(member_type, 35 | 163 | 195) {
        format!("{}: {}@{}", kind, value.i32(1)?, text(5))
    } else {
        let name = until_nul(value.tail(1));
        format!("{}: {}@{}", kind, text(1), text(name.len() + 2))
    })
}

fn format_security_identifier(value: &[u8]) -> std::result::Result<String, Truncated> {
    let authority = (value.u16be(2)? as u64) << 32 | value.u32be(4)? as u64;
    let mut text = format!("S-{}-{}-", value.byte(0)?, authority);
    for index in 0..value.byte(1)? as usize {
        text.push_str(if index > 0 { "-" } else { "" });
        text.push_str(&value.u32(8 + index * 4)?.to_string());
    }
    Ok(text)
}

/// Formats the state of a location manager of Core Location as JSON.
fn format_location_manager_state(value: &[u8]) -> std::result::Result<String, Truncated> {
    let is_extended = value.len() == 72;
    let mut members = Vec::new();
    for (name, kind, offset) in [
        ("previousAuthorizationStatusValid", 'b', 35),
        ("paused", 'b', 60),
        ("requestingLocation", 'b', 17),
        ("updatingVehicleSpeed", 'b', 65),
        ("desiredAccuracy", 'f', 8),
        ("allowsBackgroundLocationUpdates", 'b', 61),
        ("dynamicAccuracyReductionEnabled", 'b', 34),
        ("distanceFilter", 'f', 0),
        ("allowsLocationPrompts", 'b', 32),
        ("activityType", 'q', 48),
        ("groundAltitudeEnabled", 'b', 68),
        ("pausesLocationUpdatesAutomatially", 'i', 56),
        ("fusionInfoEnabled", 'b', 69),
        ("isAuthorizedForWidgetUpdates", 'b', 71),
        ("updatingVehicleHeading", 'b', 66),
        ("batchingLocation", 'b', 64),
        ("showsBackgroundLocationIndicator", 'b', 62),
        ("updatingLocation", 'b', 16),
        ("requestingRanging", 'b', 18),
        ("updatingHeading", 'b', 20),
        ("previousAuthorizationStatus", 'I', 36),
        ("allowsMapCorrection", 'b', 63),
        ("matchInfoEnabled", 'b', 67),
        ("allowsAlteredAccessoryLoctions", 'b', 33),
        ("updatingRanging", 'b', 19),
        ("limitsPrecision", 'b', 40),
        ("courtesyPromptNeeded", 'b', 70),
        ("headingFilter", 'f', 24),
    ] {
        if offset >= 64 && !is_extended {
            continue;
        }
        let text = match kind {
            'b' => (value.byte(offset)? != 0).to_string(),
            'f' => format!("{:.0}", value.f64(offset)?),
            'i' => value.i32(offset)?.to_string(),
            'I' => value.u32(offset)?.to_string(),
            _ => value.i64(offset)?.to_string(),
        };
        members.push(format!("\"{}\":{}", name, text));
    }
    Ok(format!("{{{}}}", members.join(",")))
}

/// Decodes a value of which the text does not depend on the format string.
pub fn decode_value(decoder: &str, value: &[u8]) -> String {
    let boolean = |names: [&str; 2]| Some(names[value.iter().any(|byte| *byte != 0) as usize].to_owned());
    // The size of these values is not checked by the decoders.
    let integer = value.iter().take(8).rev().fold(0_u64, |value, byte| value << 8 | *byte as u64);
    let text = match decoder {
        "bool" => boolean(["false", "true"]),
        "BOOL" => boolean(["NO", "YES"]),
        "mdns:acceptable" => boolean(["unacceptable", "acceptable"]),
        "mdns:addrmv" => boolean(["rmv", "add"]),
        "mdns:yesno" => boolean(["no", "yes"]),
        "darwin.errno" | "errno" => {
            value.array::<4>(0).ok().filter(|_| value.len() == 4).map(u32::from_le_bytes).map(|error| {
                format!("[{}: {}]", error, error_description(error))
            })
        }
        "internal:m" => (value.len() == 4).then(|| error_description(integer as u32)),
        "darwin.mode" => Some(format_file_mode(integer as u32)),
        "in_addr" | "network:in_addr" => format_ipv4(value),
        "in6_addr" | "network:in6_addr" => value.try_into().ok().map(ipv6_full),
        "network:sockaddr" | "sockaddr" => format_socket_address(value),
        "time_t" => {
            let mut time = Vec::new();
            let is_supported = crate::datetime::write_iso8601_micros((integer as i64).saturating_mul(1_000_000), &mut time);
            is_supported.then(|| String::from_utf8_lossy(&time[..19]).replace('T', " "))
        }
        "uuid_t" => (value.len() == 16).then(|| guid_be(value).to_uppercase()),
        "mask.hash" if value.is_empty() => Some("<mask.hash: (null)>".to_owned()),
        "mask.hash" => {
            Some(format!("<mask.hash: '{}'>", base64::engine::general_purpose::STANDARD.encode(value)))
        }
        "location:_CLClientManagerStateTrackerState" => value.array::<8>(0).ok().filter(|_| value.len() == 8).map(|_| {
            let is_restricted = value[4..].iter().any(|byte| *byte != 0);
            format!("{{\"locationRestricted\":{},\"locationServicesEnabledStatus\":{}}}", is_restricted, integer as u32)
        }),
        "location:_CLLocationManagerStateTrackerState" => {
            Some(value).filter(|value| matches!(value.len(), 64 | 72)).and_then(|v| format_location_manager_state(v).ok())
        }
        "location:CLClientAuthorizationStatus" => {
            let name = find(&AUTHORIZATION_STATUS, integer as u32);
            Some(name.map_or_else(|| format!("\"<decode: unknown value: {}>\"", integer), |name| format!("\"{}\"", name)))
        }
        "location:escape_only" => read_text(value).map(|text| format!("\"{}\"", text.replace('/', "\\/"))),
        "location:SqliteResult" => read_name(&SQLITE_RESULTS, value).map(|name| format!("\"{}\"", name)),
        "mdns:dns.counts" => (value.len() == 8).then(|| {
            let count = |index: usize| u16::from_le_bytes([value[index * 2], value[index * 2 + 1]]);
            format!("{}/{}/{}/{}", count(3), count(2), count(1), count(0))
        }),
        "mdns:dns.idflags" => (value.len() == 8).then(|| {
            let (flags, identifier) = (integer as u16, (integer >> 16) as u16);
            let names = format_dns_flags(flags);
            format!("id: 0x{:04X} ({}), flags: 0x{:04X} ({})", identifier, identifier, flags, names)
        }),
        "mdns:dnshdr" => (value.len() == 12).then(|| {
            let field = |index: usize| u16::from_be_bytes([value[index * 2], value[index * 2 + 1]]);
            let (identifier, flags) = (field(0), field(1));
            let names = format_dns_flags(flags);
            let counts = format!("{}/{}/{}/{}", field(2), field(3), field(4), field(5));
            format!("id: 0x{:04X} ({}), flags: 0x{:04X} ({}), counts: {}", identifier, identifier, flags, names, counts)
        }),
        "mdns:protocol" => read_name(&DNS_PROTOCOLS, value),
        "mdns:nreason" => read_name(&DNS_REASONS, value),
        "mdns:rrtype" => read_name(&DNS_RECORD_TYPES, value),
        "odtypes:mbr_details" => format_membership(value).ok(),
        "odtypes:mbridtype" => read_name(&MEMBERSHIP_TYPES, value),
        "odtypes:nt_sid_t" => format_security_identifier(value).ok(),
        "odtypes:ODError" => read_name(&OPEN_DIRECTORY_ERRORS, value),
        "signpost.description:begin_time" | "signpost.description:end_time" => (value.len() == 8).then(|| {
            let name = &decoder["signpost.description:".len()..];
            format!("__##__signpost.description#____#{}#_##_#{}##__##", name, integer)
        }),
        "signpost.telemetry:string1" | "signpost.telemetry:string2" => read_text(value).map(|text| {
            let name = &decoder["signpost.telemetry:".len()..];
            format!("__##__signpost.telemetry#____#{}#_##_#{}##__##", name, text)
        }),
        _ => return format!("<decode: unsupported decoder: {}>", decoder),
    };
    text.unwrap_or_else(|| UNSUPPORTED.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(text: &str, value: &[u8]) -> String {
        FormatString::parse(text).format([Some(value)])
    }

    #[test]
    fn formats_values() {
        assert_eq!(format("[%5d]", &(-42_i32).to_le_bytes()), "[  -42]");
        assert_eq!(format("[%-5d]", &7_u8.to_le_bytes()), "[7    ]");
        assert_eq!(format("%#x %%", &255_u32.to_le_bytes()), "0xff %");
        assert_eq!(format("%08llx", &0xbeef_u64.to_le_bytes()), "0000beef");
        assert_eq!(format("%6.2f", &1.5_f64.to_le_bytes()), "  1.50");
        assert_eq!(format("%#.4g", &15_f64.to_le_bytes()), "15.00");
        assert_eq!(format("%g", &1e-7_f64.to_le_bytes()), "1e-07");
        assert_eq!(format("%{public}.3s", b"abcdef\0"), "abc");
        assert_eq!(format("%{public,BOOL}d", &1_u32.to_le_bytes()), "YES");
        assert_eq!(format("%{private, mask.hash}s", b""), "<mask.hash: (null)>");
    }

    #[test]
    fn handles_missing_values() {
        let format = FormatString::parse("%s and %d");
        assert_eq!(format.format([None]), "<private> and <decode: missing data>");
        assert_eq!(FormatString::parse("100%").format([]), "100%");
    }
}
