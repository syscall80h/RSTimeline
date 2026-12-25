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
