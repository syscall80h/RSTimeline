//! Parsers for all supported file formats.

use crate::bytes::{guid, Bytes};
use crate::datetime::{Dt, Kind};
use crate::engine::{Ctx, ParserFilter, Result};
use crate::value::EventData;
use crate::vfs::Entry;

pub mod bencode;
pub mod bodyfile;
pub mod bsm;
pub mod chrome;
pub mod cookies;
pub mod czip;
pub mod dsv;
pub mod esedb;
pub mod filestat;
pub mod firefox_cache;
pub mod ivanti_vc0;
pub mod java_idx;
pub mod jsonl;
pub mod lnk;
pub mod macos;
pub mod mft;
pub mod mobile;
pub mod msiecf;
pub mod olecf;
pub mod onedrive;
pub mod opera;
pub mod pe;
pub mod plist;
pub mod pls_recall;
pub mod prefetch;
pub mod shell_items;
pub mod spotlight;
pub mod sqlite;
pub mod sqlite_hooks;
pub mod systemd_journal;
pub mod text;
pub mod unified_logging;
pub mod unix;
pub mod utmp;
pub mod wincc;
pub mod windows_defender;
pub mod windows_metadata;
pub mod winevt;
pub mod winevtx;
pub mod winreg;

/// A parser and the signatures of the files it supports.
pub struct Parser {
    pub name: &'static str,
    /// Offset and pattern; negative offsets are relative to the end of the file.
    /// Parsers without signatures are tried on every file that is left.
    pub signatures: &'static [(i64, &'static [u8])],
    /// Also try the parser when none of the signatures matched.
    pub always_try: bool,
    pub parse: fn(&Ctx) -> Result<()>,
}

const fn signed(
    name: &'static str,
    signatures: &'static [(i64, &'static [u8])],
    parse: fn(&Ctx) -> Result<()>,
) -> Parser {
    Parser { name, signatures, always_try: false, parse }
}

/// A parser that determines by itself if it supports a file.
const fn tried(name: &'static str, parse: fn(&Ctx) -> Result<()>) -> Parser {
    Parser { name, signatures: &[], always_try: true, parse }
}

pub fn all(filter: &ParserFilter) -> Vec<Parser> {
    let parsers = vec![
        tried("android_app_usage", mobile::parse_app_usage),
        signed("asl_log", &[(0, b"ASL DB\0\0\0\0\0\0")], macos::parse_asl),
        tried("bencode", bencode::parse),
        signed("binary_cookies", &[(0, b"cook\0")], cookies::parse_binary_cookies),
        tried("bodyfile", bodyfile::parse),
        tried("bsm_log", bsm::parse),
        signed("chrome_cache", &[(0, b"\xc3\xca\x03\xc1")], chrome::parse_cache),
        tried("chrome_preferences", chrome::parse_preferences),
        tried("cups_ipp", unix::parse_cups_ipp),
        signed("custom_destinations", &[(-4, b"\xab\xfb\xbf\xba")], lnk::parse_custom_destinations),
        tried("czip", czip::parse),
        tried("discord_ios", mobile::parse_discord),
        signed("esedb", &[(4, b"\xef\xcd\xab\x89")], esedb::parse),
        tried("firefox_cache", firefox_cache::parse_cache1),
        tried("firefox_cache2", firefox_cache::parse_cache2),
        tried("fish_history", unix::parse_fish_history),
        signed("fseventsd", &[(0, b"1SLD"), (0, b"2SLD")], macos::parse_fseventsd),
        tried("ivanti_vc0", ivanti_vc0::parse),
        tried("java_idx", java_idx::parse),
        tried("jsonl", jsonl::parse),
        signed("lnk", &[(4, b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F")], lnk::parse),
        signed("locate_database", &[(0, b"\0mlocate")], unix::parse_locate_database),
        signed("mac_keychain", &[(0, b"kych")], macos::parse_keychain),
        tried("mcafee_protection", dsv::parse_mcafee),
        signed("mft", &[(0, b"FILE")], mft::parse),
        signed("msiecf", &[(0, b"Client UrlCache MMF Ver ")], msiecf::parse),
        signed(
            "olecf",
            &[(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), (0, b"\x0e\x11\xfc\r\xd0\xcf\x11\x0e")],
            olecf::parse,
        ),
        tried("networkminer_fileinfo", dsv::parse_network_miner),
        signed("onedrive_log", &[(0, b"EBFGONED")], onedrive::parse),
        tried("opera_global", opera::parse_global_history),
        tried("opera_typed_history", opera::parse_typed_history),
        signed("pe", &[(0, b"MZ")], pe::parse),
        Parser { name: "plist", signatures: &[(0, b"bplist")], always_try: true, parse: plist::parse },
        tried("pls_recall", pls_recall::parse),
        signed("prefetch", &[(4, b"SCCA"), (0, b"MAM\x04")], prefetch::parse),
        tried("simatic_s7", wincc::parse_simatic_s7),
        signed("spotlight_storedb", &[(0, b"8tsd")], spotlight::parse),
        signed("sqlite", &[(0, b"SQLite format 3")], sqlite::parse),
        tried("symantec_scanlog", dsv::parse_symantec),
        signed("systemd_journal", &[(0, b"LPKSHHRH")], systemd_journal::parse),
        tried("text", text::parse),
        tried("trendmicro_url", dsv::parse_trend_micro_web_reputation),
        tried("trendmicro_vd", dsv::parse_trend_micro_virus_detection),
        tried("wincc_sys", wincc::parse_system_log),
        signed("windefender_history", &[(48, b"M\0a\0g\0i\0c\0.\0V\0e\0r\0s\0i\0o\0n\0:\x001\0.\x002\0")], windows_defender::parse),
        signed("winevt", &[(4, b"LfLe")], winevt::parse),
        signed("winevtx", &[(0, b"ElfFile\0")], winevtx::parse),
        tried("winpca_db0", dsv::parse_windows_pca_database),
        tried("winpca_dic", dsv::parse_windows_pca_dictionary),
        signed("winreg", &[(0, b"regf")], winreg::parse),
        tried("recycle_bin", windows_metadata::parse_recycle_bin),
        tried("recycle_bin_info2", windows_metadata::parse_recycle_bin_info2),
        tried("rplog", windows_metadata::parse_restore_point),
        signed(
            "unified_logging",
            &[(0, b"\x00\x10\x00\x00\x11\x00\x00\x00\xd0\x00\x00\x00\x00\x00\x00\x00")],
            unified_logging::parse,
        ),
        tried("usnjrnl", mft::parse_usnjrnl),
        tried("utmp", utmp::parse_utmp),
        signed("utmpx", &[(0, b"utmpx-1.00\0")], utmp::parse_utmpx),
        tried("winjob", windows_metadata::parse_winjob),
    ];
    parsers.into_iter().filter(|p| filter.enabled(p.name)).collect()
}

/// Names of all parsers and plugins.
pub fn names() -> Vec<String> {
    let mut names = vec!["filestat".to_owned()];
    for parser in all(&ParserFilter::default()) {
        names.push(parser.name.to_owned());
        let plugins: Vec<&str> = match parser.name {
            "bencode" => bencode::PLUGINS.to_vec(),
            "czip" => czip::PLUGINS.to_vec(),
            "esedb" => esedb::plugin_names().collect(),
            "jsonl" => jsonl::plugin_names().collect(),
            "olecf" => olecf::PLUGINS.to_vec(),
            "plist" => plist::plugin_names().collect(),
            "sqlite" => sqlite::plugin_names().collect(),
            "text" => text::plugin_names().collect(),
            "winreg" => winreg::plugin_names(),
            _ => Vec::new(),
        };
        names.extend(plugins.into_iter().map(|plugin| format!("{}/{}", parser.name, plugin)));
    }
    names.sort_unstable();
    names
}

/// Tests for files whose contents are handled elsewhere or never parsed.
pub fn skip_content(entry: &Entry) -> bool {
    const IGNORED_FILES: [&str; 6] = [
        "/hiberfil.sys",
        "/pagefile.sys",
        "/swapfile.sys",
        "/private/var/vm/sleepimage",
        "/private/var/vm/swapfile0",
        "/private/var/vm/swapfile1",
    ];
    let has_file = |levels: usize, name: &str| {
        let directory = (0..levels).try_fold(entry.path.as_str(), |path, _| Some(path.rsplit_once(entry.fs.separator())?.0));
        let path = directory.map(|directory| format!("{}{}{}", directory, entry.fs.separator(), name));
        path.is_some_and(|path| entry.fs.clone().lookup(&path).is_some())
    };
    let name = entry.name().as_bytes();
    let is_hexadecimal = |digits: &[u8]| digits.iter().all(u8::is_ascii_hexdigit);
    match name.len() {
        // Data files of the caches of Chrome and Firefox are handled with their index.
        8 if matches!(&name[..2], b"f_" | b"F_") && is_hexadecimal(&name[2..]) => has_file(1, "index"),
        8 if is_hexadecimal(&name[..5]) && matches!(name[5], b'd' | b'm') && name[6..].iter().all(u8::is_ascii_digit) => {
            has_file(4, "_CACHE_MAP_")
        }
        40 if is_hexadecimal(name) => has_file(2, "index"),
        _ => IGNORED_FILES.contains(&entry.relative_path().to_lowercase().as_str()),
    }
}

/// Produces the creation time and MAC address of a version 1 UUID in a droid.
pub fn distributed_link_tracking(ctx: &Ctx, parser: &str, identifier: &[u8], origin: &str) {
    let Ok(d) = identifier.array::<16>(0) else { return };
    if d[7] >> 4 != 1 || d[8] & 0xc0 != 0x80 {
        return;
    }
    let time = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7] & 0x0f]);
    let mac_address: Vec<String> = d[10..].iter().map(|b| format!("{:02x}", b)).collect();
    ctx.emit(
        parser,
        EventData::new("windows:distributed_link_tracking:creation")
            .with("creation_time", Dt::int(Kind::Uuid, time))
            .with("mac_address", mac_address.join(":"))
            .with("origin", origin)
            .with("uuid", guid(&d)),
    );
}
