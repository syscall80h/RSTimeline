//! Runs the program on test files of Plaso, the numbers of events are those of Plaso.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn test_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name)
}

/// Decompresses a test file, the directory must be kept while it is used.
fn decompress(name: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(name);
    let file = std::fs::File::open(test_file(&format!("{}.gz", name))).unwrap();
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(file).read_to_end(&mut data).unwrap();
    std::fs::write(&path, data).unwrap();
    (directory, path)
}

fn run(source: &Path, arguments: &[&str]) -> Output {
    let program = env!("CARGO_BIN_EXE_rstimeline");
    let output = Command::new(program).args(["--output", "-"]).args(arguments).arg(source).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output
}

fn events(source: &Path, arguments: &[&str]) -> Vec<Value> {
    let output = run(source, arguments);
    let text = String::from_utf8(output.stdout).unwrap();
    text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

fn count(events: &[Value], field: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for event in events {
        *counts.entry(event[field].as_str().unwrap().to_owned()).or_default() += 1;
    }
    counts
}

#[test]
fn ewf_image_with_ext_file_system() {
    let events = events(&test_file("image.E01"), &[]);
    assert_eq!(events.len(), 15);
    let event = events.iter().find(|event| event["filename"] == "/passwords.txt").unwrap();
    assert_eq!(event["display_name"], "EXT:/passwords.txt");
    assert_eq!(event["pathspec"]["parent"]["type_indicator"], "EWF");
    assert_eq!(event["file_size"], 116);
    // Fields without which Timesketch does not import an event.
    for event in &events {
        for field in ["message", "datetime", "timestamp_desc"] {
            assert!(event[field].is_string(), "missing {}: {}", field, event);
        }
    }
}

#[test]
fn logical_volumes() {
    let (_directory, path) = decompress("lvm.raw");
    let events = events(&path, &[]);
    assert_eq!(events.len(), 18);
    assert!(events.iter().any(|event| event["pathspec"]["parent"]["location"] == "/lvm1"));
}

#[test]
fn partition_with_ntfs_file_system() {
    let (_directory, path) = decompress("usnjrnl.qcow2");
    let events = events(&path, &["--parsers", "all"]);
    let expected = [("filestat", 76), ("mft", 215), ("usnjrnl", 19)];
    assert_eq!(count(&events, "parser"), expected.map(|(name, count)| (name.to_owned(), count)).into());
    assert!(events.iter().any(|event| event["pathspec"]["parent"]["location"] == "/p1"));
}

#[test]
fn volume_shadow_copies() {
    let (_directory, path) = decompress("vsstest.qcow2");
    let all = events(&path, &["--vss-stores", "all"]);
    let current = events(&path, &[]);
    let only_second = events(&path, &["--vss-stores", "2", "--vss-only"]);
    let has_prefix = |event: &&Value, prefix: &str| event["display_name"].as_str().unwrap().starts_with(prefix);
    assert_eq!(all.len(), 1278);
    assert!(!current.iter().any(|event| has_prefix(&event, "VSS")));
    assert_eq!(
        only_second.iter().filter(|event| has_prefix(event, "VSS2:NTFS:")).count(),
        all.iter().filter(|event| has_prefix(event, "VSS2:NTFS:")).count(),
    );
}

/// Returns the first event of a file.
fn find<'a>(events: &'a [Value], display_name: &str) -> &'a Value {
    events.iter().find(|event| event["display_name"] == display_name).unwrap()
}

/// SHA-256 hash of the same file in the images of Plaso.
const PASSWORDS_HASH: &str = "02a2a6af2f1ecf4720d7d49d640f0d0a269a7ec733e41973bdd34f09dad0e252";

#[test]
fn disk_image_with_apfs_container() {
    let (_directory, path) = decompress("apfs.dmg");
    let events = events(&path, &[]);
    assert_eq!(events.len(), 55);
    let event = find(&events, "APFS:/passwords.txt");
    assert_eq!(event["sha256_hash"], PASSWORDS_HASH);
    assert_eq!(event["pathspec"]["parent"]["location"], "/apfs1");
}

#[test]
fn compressed_disk_image_with_hfs_file_system() {
    let events = events(&test_file("hfsplus_zlib.dmg"), &[]);
    assert_eq!(events.len(), 39);
    assert_eq!(find(&events, "HFS:/passwords.txt")["sha256_hash"], PASSWORDS_HASH);
    assert_eq!(find(&events, "HFS:/a_link")["file_entry_type"], "link");
}

#[test]
fn image_with_xfs_file_system() {
    let (_directory, path) = decompress("xfs.raw");
    let events = events(&path, &[]);
    assert_eq!(events.len(), 424);
    assert_eq!(find(&events, "XFS:/a_directory/a_file")["attribute_names"][0], "user.myxattr");
    let sparse_file = find(&events, "XFS:/sparse");
    assert_eq!(sparse_file["file_size"], 100_003);
    assert_eq!(sparse_file["sha256_hash"], "9e46b529d4c7c5464586ae5ee5fe24b3145376ce6855984efe9b83f2725daa32");
}

#[test]
fn image_with_iso9660_file_system() {
    let (_directory, path) = decompress("iso9660.raw");
    let events = events(&path, &[]);
    assert_eq!(events.len(), 5);
    let event = find(&events, "TSK:/PASSWORDS.TXT");
    assert_eq!(event["sha256_hash"], PASSWORDS_HASH);
    // The offset of UTC+2 is applied, contrary to Plaso.
    assert_eq!(event["timestamp"], 1_626_962_852_000_000_i64);
}

#[test]
fn output_formats_have_the_same_events() {
    let source = test_file("syslog.tgz");
    let events = events(&source, &["--year", "2012"]);
    assert!(events.iter().any(|event| event["parser"] == "text/syslog_traditional"));
    let json: Value = serde_json::from_slice(&run(&source, &["--year", "2012", "--format", "json"]).stdout).unwrap();
    assert_eq!(json.as_object().unwrap().values().cloned().collect::<Vec<_>>(), events);
    let csv = String::from_utf8(run(&source, &["--year", "2012", "--format", "csv"]).stdout).unwrap();
    assert_eq!(csv.lines().next(), Some("datetime,timestamp_desc,source,source_long,message,parser,display_name,tag"));
    assert_eq!(csv.lines().count(), events.len() + 1);
}

#[test]
fn time_zone_of_local_times() {
    let find = |zone| {
        let events = events(&test_file("syslog.tgz"), &["--year", "2012", "--timezone", zone]);
        let event = events.into_iter().find(|event| event["parser"] == "text/syslog_traditional").unwrap();
        event["timestamp"].as_i64().unwrap()
    };
    assert_eq!(find("UTC") - find("Europe/Paris"), 3_600_000_000);
}

/// Creates a collection with a file, cookies, an executable and an archive with a file.
fn collection() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("C");
    std::fs::create_dir_all(root.join("Windows/System32/config")).unwrap();
    std::fs::write(root.join("file.txt"), "text").unwrap();
    std::fs::copy(test_file("syslog.tgz"), root.join("logs.tgz")).unwrap();
    let cookies = rusqlite::Connection::open(root.join("Cookies")).unwrap();
    cookies
        .execute_batch(
            "CREATE TABLE meta (key, value);
            CREATE TABLE cookies (creation_utc, expires_utc, has_expires, host_key, is_httponly, is_persistent,
                is_secure, last_access_utc, name, path, value);
            INSERT INTO cookies VALUES (13400000000000000, 15000000000000000, 1, 'example.com', 0, 1, 0,
                13400000001000000, 'name', '/', '');",
        )
        .unwrap();
    let mut program = vec![0; 512];
    program[..2].copy_from_slice(b"MZ");
    program[60] = 64;
    program[64..68].copy_from_slice(b"PE\0\0");
    program[72..76].copy_from_slice(&0xf000_0000_u32.to_le_bytes());
    program[88..90].copy_from_slice(&0x20b_u16.to_le_bytes());
    std::fs::write(root.join("program.exe"), program).unwrap();
    directory
}

#[test]
fn only_activity() {
    let directory = collection();
    let is_copy = |event: &&Value| {
        event["parser"] == "filestat" && event["display_name"].as_str().unwrap().starts_with("OS:")
    };
    let has_time = |events: &[Value], name: &str| events.iter().any(|event| event["timestamp_desc"] == name);
    let has_parser = |events: &[Value], name: &str| events.iter().any(|event| event["parser"] == name);
    let source = directory.path();

    let all = events(source, &["--parsers", "all", "--archives", "tar"]);
    assert!(has_time(&all, "Expiration Time") && has_parser(&all, "pe"));

    // Without an $MFT, the times of the copies are the only ones.
    let activity = events(source, &["--parsers", "all", "--archives", "tar", "--activity-only"]);
    assert!(!has_time(&activity, "Expiration Time") && !has_parser(&activity, "pe"));
    assert!(has_time(&activity, "Creation Time") && has_parser(&activity, "sqlite/chrome_66_cookies"));
    let removed = all.iter().filter(|e| e["timestamp_desc"] == "Expiration Time" || e["parser"] == "pe").count();
    assert_eq!(activity.len(), all.len() - removed);
    assert!(activity.iter().any(|event| is_copy(&event)));

    std::fs::write(source.join("C/$MFT"), "FILE").unwrap();
    let activity = events(source, &["--parsers", "all", "--archives", "tar", "--activity-only"]);
    assert_eq!(activity.iter().filter(is_copy).count(), 0);
    assert!(has_parser(&activity, "filestat"), "times of files in an archive are missing");
    assert!(events(source, &["--parsers", "all"]).iter().any(|event| is_copy(&event)));

    // The parser of the $MFT is added to the presets, but not to the parsers of the user.
    assert_eq!(events(source, &["--activity-only"]).iter().filter(is_copy).count(), 0);
    let selected = events(source, &["--parsers", "filestat", "--activity-only"]);
    assert!(selected.iter().any(|event| is_copy(&event)));
}

#[test]
fn only_activity_in_zip_archive_and_disk_image() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("collection.zip");
    let entries: [(&str, &[u8]); 2] = [("C/$MFT", b"FILE"), ("C/file.txt", b"text")];
    std::fs::write(&path, stored_zip(&entries)).unwrap();
    // The third is that of the directory.
    assert_eq!(count(&events(&path, &["--parsers", "all"]), "parser")["filestat"], 3);
    assert!(events(&path, &["--parsers", "all", "--activity-only"]).is_empty());

    // The times of files in a disk image are original.
    let (_directory, path) = decompress("usnjrnl.qcow2");
    assert_eq!(events(&path, &["--parsers", "all", "--activity-only"]), events(&path, &["--parsers", "all"]));
}

/// Creates a zip archive without compression.
fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut data, mut directory) = (Vec::new(), Vec::new());
    for (name, content) in files {
        let mut crc = flate2::Crc::new();
        crc.update(content);
        let mut header = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x50];
        header.extend(crc.sum().to_le_bytes());
        header.extend([(content.len() as u32).to_le_bytes(); 2].concat());
        header.extend((name.len() as u16).to_le_bytes());
        header.extend([0, 0]);
        directory.extend(b"PK\x01\x02\x14\0");
        directory.extend(&header);
        directory.extend([0; 10]);
        directory.extend((data.len() as u32).to_le_bytes());
        directory.extend(name.as_bytes());
        data.extend(b"PK\x03\x04");
        data.extend(&header);
        data.extend(name.as_bytes());
        data.extend(*content);
    }
    let offset = data.len() as u32;
    data.extend(&directory);
    data.extend(b"PK\x05\x06\0\0\0\0");
    data.extend([(files.len() as u16).to_le_bytes(); 2].concat());
    data.extend((directory.len() as u32).to_le_bytes());
    data.extend(offset.to_le_bytes());
    data.extend([0, 0]);
    data
}
