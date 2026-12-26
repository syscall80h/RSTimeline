//! Fast DFIR super timeline generator with Plaso compatible output.

mod apfs;
mod archive;
mod binxml;
mod bytes;
mod cfb;
mod compression;
mod datetime;
mod engine;
mod ese;
mod ext;
mod fat;
mod formatters;
mod hfs;
mod image;
mod iso9660;
mod msie_zones;
mod ntfs;
mod ntfs_volume;
mod output;
mod parsers;
mod pe;
mod plist;
mod presets;
mod progress;
mod regf;
mod regf_log;
mod source;
mod sqlite;
mod system;
mod text;
mod value;
mod vfs;
mod vshadow;
mod windows_tables;
mod winevt_rc;
mod xfs;

use anyhow::{bail, Context, Result};
use clap::Parser;
use engine::{App, Hasher, Options, ParserFilter};
use output::{Format, Sink};
use progress::{Bar, Progress};
use source::{Selection, Selections};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use system::System;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Extracts a super timeline from directories, archives, disk images and files.
#[derive(Parser)]
#[command(version, about)]
struct Arguments {
    /// Directory, archive, disk image or other file to process.
    #[arg(required_unless_present = "list_parsers")]
    source: Option<PathBuf>,

    /// Output file, or "-" for standard output.
    #[arg(short, long, default_value = "timeline.jsonl")]
    output: PathBuf,

    /// Output format, derived from the output file extension by default.
    #[arg(short, long, value_enum)]
    format: Option<Format>,

    /// Overwrite an existing output file.
    #[arg(long)]
    overwrite: bool,

    /// Comma separated presets, parsers or parser/plugin names, prefix with "!" to exclude.
    #[arg(short, long, value_delimiter = ',', allow_hyphen_values = true)]
    parsers: Vec<String>,

    /// Print the names of the available parsers and presets and exit.
    #[arg(long)]
    list_parsers: bool,

    /// Comma separated types of archives in the source to process: tar, zip, all or none.
    #[arg(long, value_delimiter = ',', default_value = "none")]
    archives: Vec<String>,

    /// Partitions of a disk image to process, such as "1,3..5" or "all".
    #[arg(long, default_value = "all", value_parser = Selection::parse)]
    partitions: Selection,

    /// Logical volumes of a disk image to process, such as "1,3..5" or "all".
    #[arg(long, default_value = "all", value_parser = Selection::parse)]
    volumes: Selection,

    /// Volume shadow copies of a disk image to process, such as "1,3..5", "all" or "none".
    #[arg(long, default_value = "none", value_parser = Selection::parse)]
    vss_stores: Selection,

    /// Do not process the current volume when volume shadow copies are selected.
    #[arg(long)]
    vss_only: bool,

    /// Comma separated hashes to calculate for every file, or "none".
    #[arg(long, value_delimiter = ',', default_value = "sha256")]
    hashers: Vec<String>,

    /// Do not hash files larger than this number of bytes, 0 for no limit.
    #[arg(long, default_value_t = 0)]
    hasher_file_size_limit: u64,

    /// Time zone of local times, used when the evidence does not define one.
    #[arg(short = 'z', long)]
    timezone: Option<chrono_tz::Tz>,

    /// Initial year of logs that do not contain one.
    #[arg(long)]
    year: Option<i32>,

    /// Use the name of the system as hostname of events that do not have one.
    #[arg(long)]
    output_fallback_hostname: bool,

    /// Leave out times that are not of activity: expiration and compilation times, and those of
    /// the collected copies of files when the collection has an $MFT.
    #[arg(long)]
    activity_only: bool,

    /// Number of worker threads, 0 for one per CPU.
    #[arg(short, long, default_value_t = 0)]
    workers: usize,

    /// Megabytes of events to keep in memory before using temporary files.
    #[arg(long, default_value_t = 2048)]
    memory: usize,

    /// Directory for temporary files.
    #[arg(long)]
    temporary_directory: Option<PathBuf>,

    /// Write warnings to this file.
    #[arg(long)]
    logfile: Option<PathBuf>,

    /// Do not show the progress and a summary.
    #[arg(short, long)]
    quiet: bool,
}

fn parse_hashers(names: &[String]) -> Result<Vec<Hasher>> {
    let mut hashers = Vec::new();
    for name in names {
        match name.as_str() {
            "none" => return Ok(Vec::new()),
            "all" => return Ok(vec![Hasher::Md5, Hasher::Sha1, Hasher::Sha256]),
            "md5" => hashers.push(Hasher::Md5),
            "sha1" => hashers.push(Hasher::Sha1),
            "sha256" => hashers.push(Hasher::Sha256),
            _ => bail!("unsupported hasher: {}", name),
        }
    }
    Ok(hashers)
}

fn archive_types(names: &[String]) -> Result<Vec<String>> {
    match names {
        [name] if name == "none" => Ok(Vec::new()),
        [name] if name == "all" => Ok(vec!["tar".to_owned(), "zip".to_owned()]),
        _ => match names.iter().find(|name| !["tar", "zip"].contains(&name.as_str())) {
            Some(name) => bail!("unsupported archive type: {}", name),
            None => Ok(names.to_vec()),
        },
    }
}

fn parser_filter(names: &[String]) -> ParserFilter {
    let mut filter = ParserFilter::default();
    for name in names.iter().map(|name| name.trim().to_lowercase()).filter(|name| name != "all") {
        match name.strip_prefix('!') {
            Some(name) => presets::expand(name, &mut filter.exclude),
            None => presets::expand(&name, &mut filter.include),
        }
    }
    filter
}

fn output_format(arguments: &Arguments) -> Format {
    arguments.format.unwrap_or_else(|| match arguments.output.extension().and_then(|e| e.to_str()) {
        Some("csv") => Format::Csv,
        Some("json") => Format::Json,
        _ => Format::Jsonl,
    })
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    if arguments.list_parsers {
        for name in parsers::names() {
            println!("{}", name);
        }
        for preset in presets::presets() {
            println!("{}: {}", preset.name, preset.parsers.join(", "));
        }
        return Ok(());
    }
    let started = std::time::Instant::now();
    let source = arguments.source.clone().context("missing source")?;
    let source = std::fs::canonicalize(&source).with_context(|| format!("unable to open {}", source.display()))?;
    // The canonical paths of Windows have a prefix that would be visible in the events.
    let source = if cfg!(windows) { std::path::absolute(arguments.source.as_ref().unwrap_or(&source))? } else { source };
    let to_stdout = arguments.output.as_os_str() == "-";
    if !to_stdout && arguments.output.exists() && !arguments.overwrite {
        bail!("{} already exists, use --overwrite to replace it", arguments.output.display());
    }
    // Opened before processing, so a wrong path is not reported after hours of work.
    let mut output: Box<dyn std::io::Write> = if to_stdout {
        Box::new(std::io::stdout())
    } else {
        let file = std::fs::File::create(&arguments.output);
        Box::new(file.with_context(|| format!("unable to create {}", arguments.output.display()))?)
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(arguments.workers)
        .stack_size(16 << 20)
        .build_global()
        .context("unable to start workers")?;
    std::panic::set_hook(Box::new(|_| {}));

    let log = match &arguments.logfile {
        Some(path) => Some(Mutex::new(std::io::BufWriter::new(
            std::fs::File::create(path).with_context(|| format!("unable to create {}", path.display()))?,
        ))),
        None => None,
    };
    if let Some(path) = &arguments.temporary_directory {
        let _ = tempfile::env::override_temp_dir(path);
    }
    let selections = Selections {
        partitions: arguments.partitions.clone(),
        volumes: arguments.volumes.clone(),
        snapshots: arguments.vss_stores.clone(),
        only_snapshots: arguments.vss_only,
    };
    let roots = source::open(&source, &selections)?;
    let systems: Vec<System> = roots.iter().flat_map(system::find_systems).collect();
    for system in systems.iter().filter(|system| !arguments.quiet && (system.is_image || arguments.timezone.is_none())) {
        if let Some(time_zone) = system.time_zone {
            eprintln!("{}: local times are in time zone {}", engine::display_name(&system.root), time_zone);
        }
    }
    let mut names = arguments.parsers.clone();
    // Like Plaso, only the operating system at the root of a directory or disk image determines the presets.
    let is_root = |system: &System| {
        let is_archive = matches!(system.root.fs.type_indicator(), "TAR" | "ZIP");
        !is_archive && (system.is_image && system.root.path.len() == 1 || system.root.path == roots[0].path)
    };
    if let Some(system) = systems.iter().find(|system| names.is_empty() && is_root(system)) {
        names.extend(system.presets().into_iter().map(str::to_owned));
        if !names.is_empty() && !arguments.quiet {
            eprintln!("{} detected, using presets: {} (--parsers all for all parsers)", system.family, names.join(", "));
        }
    }
    let collection = roots.iter().find(|root| arguments.activity_only && system::is_collection_with_mft(root));
    if collection.is_some() && arguments.parsers.is_empty() && !names.is_empty() {
        // Not part of the presets, but it replaces the times of the files.
        names.push("mft".to_owned());
    }
    let parser_filter = parser_filter(&names);
    let copies = collection.filter(|_| parser_filter.enabled("mft")).map(|root| root.fs.clone());
    if collection.is_some() && !arguments.quiet {
        eprintln!("{}", match copies.is_some() {
            true => "times of files are read from the $MFT, not from the collected copies",
            false => "times of the collected copies of files are kept, add the parser mft to use those of the $MFT",
        });
    }
    let app = App {
        formatters: formatters::Formatters::load().context("invalid formatter definitions")?,
        resources: Default::default(),
        systems,
        registry: Default::default(),
        sink: Sink::new(
            output_format(&arguments),
            rayon::current_num_threads(),
            arguments.memory << 20,
            tempfile::env::temp_dir(),
        ),
        parsers: parsers::all(&parser_filter),
        options: Options {
            hashers: parse_hashers(&arguments.hashers)?,
            hash_size_limit: arguments.hasher_file_size_limit,
            archives: archive_types(&arguments.archives)?,
            time_zone: arguments.timezone,
            preferred_year: arguments.year,
            parser_filter,
            fallback_hostname: arguments.output_fallback_hostname,
            activity_only: arguments.activity_only,
            copies,
            log,
        },
        files: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        warnings: AtomicU64::new(0),
        progress: Default::default(),
    };

    let bar = Bar::show("Extracting", &app.progress, !arguments.quiet);
    app.process_trees(roots);
    drop(bar);

    let extracted = started.elapsed();
    let App { sink, files, bytes, warnings, options, .. } = app;
    if let Some(log) = options.log {
        use std::io::Write;
        log.into_inner().unwrap().flush()?;
    }
    let progress = Arc::new(Progress::default());
    // The bar would be mixed with the events when these are written to the terminal.
    let is_shown = !arguments.quiet && !(to_stdout && std::io::stdout().is_terminal());
    let bar = Bar::show("Writing", &progress, is_shown);
    let events = sink.finish(&mut *output, &progress)?;
    drop(bar);
    if !arguments.quiet {
        eprintln!(
            "{} events from {} files ({:.1} MiB), {} warnings, {:.2}s extraction, {:.2}s total",
            events,
            files.load(Ordering::Relaxed),
            bytes.load(Ordering::Relaxed) as f64 / 1_048_576.0,
            warnings.load(Ordering::Relaxed),
            extracted.as_secs_f64(),
            started.elapsed().as_secs_f64(),
        );
    }
    Ok(())
}
