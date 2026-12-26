# RSTimeline

Fast super timeline generator for digital forensics and incident response (DFIR).

RSTimeline reads the same evidence as [Plaso](https://github.com/log2timeline/plaso) (`log2timeline` and `psort`),
produces the same events with the same field names, messages and parser names, and does so in a single step with one
self-contained executable.

Measured on a computer with 4 processor cores, compared with Plaso 20261121:

| Evidence                                             | Events    | RSTimeline | Plaso (log2timeline and psort) |
|------------------------------------------------------|-----------|------------|--------------------------------|
| NTFS image with the test files of Plaso, 189 MiB     | 261 496   | 0.6 s      | 138 s                          |
| Directory with 6 copies of all test files, 4.2 GiB   | 5 128 401 | 14 s       | not measured                   |

## Install

Executables for Linux and Windows are attached to every [release](https://github.com/syscall80h/RSTimeline/releases),
with their SHA-256 hashes. They have no dependencies.

## Build

A recent stable [Rust](https://www.rust-lang.org/tools/install) toolchain and a C compiler (for the bundled SQLite) are
needed. The result has no other dependencies.

```
cargo build --release
```

The executable is `target/release/rstimeline`.

## Usage

```
# A directory: a mounted disk or a collection made by KAPE, Velociraptor, UAC, ...
rstimeline /evidence/collection --output timeline.jsonl

# An archive: zip or tar, also when compressed with gzip, bzip2 or xz
rstimeline collection.zip --output timeline.csv

# A disk image with all its partitions and volume shadow copies
rstimeline disk.E01 --vss-stores all --output timeline.jsonl
```

More examples:

```
# Every parser, including those that are not in the presets, such as mft for the $MFT
rstimeline /evidence/collection --parsers all --output timeline.csv

# Only what happened on the system: no expiration dates, compilation dates or dates of the collected copies
rstimeline /evidence/collection --parsers all --activity-only --output activity.csv

# Only some artifacts: event logs, prefetch files and the registry
rstimeline /evidence/collection --parsers winevtx,prefetch,winreg --output execution.csv

# Everything but the times of files, without hashes to be faster
rstimeline /evidence/collection --parsers 'all,!filestat,!mft,!usnjrnl' --hashers none --output timeline.csv

# Replace an earlier result, and list what could not be parsed
rstimeline /evidence/collection --output timeline.csv --overwrite --logfile warnings.log

# Logs in local time without a year
rstimeline /evidence/var/log --timezone Europe/Paris --year 2024 --output logs.jsonl

# Search the events without an intermediate file
rstimeline /evidence/collection --quiet --output - | grep -i powershell
```

The format follows from the extension of the output file or from `--format`:

| Format  | Contents                                                                                     |
|---------|----------------------------------------------------------------------------------------------|
| `jsonl` | one event per line, like `psort -o json_line` with an additional `datetime` field (default)   |
| `csv`   | the default fields of `psort -o dynamic`                                                     |
| `json`  | one object with all events, like `psort -o json` with an additional `datetime` field          |

A progress bar is shown on a terminal, unless `--quiet` is used.

Events are sorted by time and duplicates are removed. Useful options, see `--help` for all of them:

| Option                          | Purpose                                                                    |
|---------------------------------|----------------------------------------------------------------------------|
| `--parsers win7,!filestat`      | presets, parsers or `parser/plugin` names, `!` excludes; `all` for everything |
| `--list-parsers`                | print the names of the parsers, plugins and presets                         |
| `--archives tar,zip`            | also process the files in archives within the source                       |
| `--timezone Europe/Paris`       | time zone of local times                                                   |
| `--year 2024`                   | initial year of logs without one                                           |
| `--partitions`, `--volumes`     | select partitions and logical volumes, such as `1,3..5`                     |
| `--vss-stores all`, `--vss-only`| process volume shadow copies, which are only reported by default            |
| `--hashers md5,sha256`          | hashes of the files, `sha256` by default, `none` is faster                  |
| `--output-fallback-hostname`    | add the name of the system to events without a hostname                    |
| `--activity-only`               | leave out dates that are not of activity, see [below](#only-activity)      |
| `--logfile warnings.log`       | write files and records that could not be parsed                            |

Like Plaso, the presets of the operating system are used when one is found at the root of a directory or disk image.
These do not include every parser, for example not `mft` on Windows. Use `--parsers all` for everything.

### Only activity

Some dates are correct but do not tell when something happened, and are often in the future. `--activity-only` leaves out:

- expiration dates, such as those of cookies and cached files
- compilation dates of executables: the `Link Time` of an AMCache, the events of `pe` and firmware. Windows is built in
  such a way that this field often has a hash instead of a date, which gives years such as 2103.
- `filestat` events of a collection of files (a directory, zip or tar) that has an `$MFT`. They have the times of the
  copies, those of the original files are read from the `$MFT`. The parser `mft` is added to the presets for this. When
  `--parsers` is used without `mft`, the `filestat` events are kept.

Without this option, the events are the same as those of Plaso.

### Timesketch

Upload the `jsonl` or `csv` file in the web interface, or use the importer:

```
timesketch_importer --sketch_id 1 --timeline_name host1 timeline.jsonl
```

## Supported sources

- **Parsers**: the 247 parsers and plugins of Plaso that `--list-parsers` prints, with the same names.
- **Images**: raw (also split as `.001`), EWF (`.E01`, also split), QCOW2, VHD, VHDX, VMDK and Apple disk images (`.dmg`).
- **Volumes**: MBR, GPT and Apple partitions, APFS containers, linear LVM volumes and NTFS volume shadow copies.
- **File systems**: NTFS (compressed and sparse files, alternate data streams, Windows Overlay Filter),
  APFS and HFS+ (compressed files, hard links, resource forks), ext2, ext3, ext4, XFS (versions 4 and 5),
  FAT12, FAT16, FAT32, exFAT and ISO 9660 (Joliet and Rock Ridge names).

Not supported, although Plaso does: encrypted volumes (BitLocker, LUKS, FileVault, encrypted APFS volumes, which are
skipped), sparse disk images of macOS, EWF version 2 (`.Ex01`), differential images, the `.plaso` storage format and the
analysis plugins and event filters of `psort`. Mount such a volume and process it as a directory. APFS snapshots, Fusion
drives and UDF file systems are not supported either.

## Differences with Plaso

The output was compared event by event with that of Plaso on all of its test files. What differs, on purpose:

**Time zones.** The time zone that is found in a directory or archive is applied to local times, Plaso only does so for
disk images. The time zone is printed, and `--timezone` overrides it. Dates of files on FAT and exFAT file systems are
correct, those of Plaso are 31 days late. Dates on ISO 9660 file systems have an offset from UTC, which Plaso ignores.

**Registry transaction logs.** Changes in the `.LOG1`, `.LOG2` and `.LOG` files next to a registry file that was not
completely written are applied before it is read. Plaso ignores them and shows the outdated keys.

**Quotes in CSV files.** Fields that contain quotes are quoted and their quotes doubled, as in RFC 4180. Plaso writes them
as they are, which some programs cannot read.

**Windows event messages.** Message strings are read from the DLL files in the evidence when these are present, then from
the database that is part of Plaso. Plaso loses messages when the registry defines a provider without its DLL file.

**Data that Plaso does not read** and hence gives additional events or values:
- Firefox downloads after a row with invalid JSON, long response headers in WebCache, UAL system identities of every database
- `winfirewall` logs, which no longer work in Plaso, `xchatlog` lines after a header that is not in English
- systemd journals after a compact one, BSM records with socket addresses or groups, a certificate date in a KeyChain
- syslog process identifiers of more than 5 digits, control characters in log lines, IIS logs that repeat their header
- extended attribute names of ext files that Plaso forgets, change journals (`$J`) in a collection of files
- Rock Ridge names on ISO 9660 file systems, of which Plaso only has the short names, and files with multiple extents
- sparse files and files of multiple LZFSE blocks on APFS, for which Plaso has a wrong hash or an error
- UTF-16 names of `winpca` files, empty columns of `mcafee_protection`

**Other values.** Offsets in `bodyfile` and `android_logcat` are those of the line. Firefox cookies that match both versions
are always reported as `firefox_10_cookies` and the keys of an AMCache by `amcache`, Plaso picks one at random. The width
and precision of numbers in macOS unified logs are not swapped. The content of sparse files of more than 1 TiB is not
read when they are larger than their volume.

## Development

```
cargo test
```

Every push to `main` publishes a release: when the tests pass, GitHub Actions increments the patch number of the last tag,
builds the executables, creates the tag and publishes them. To change the major or minor number, set `version` in
`Cargo.toml`. A commit message with `[skip ci]` does not publish anything.

The formatters, timeliner definitions, presets and event message database in `data` come from Plaso. RSTimeline is not
affiliated with the Plaso project. It is licensed under the Apache License 2.0, see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
