//! Fast DFIR super timeline generator with Plaso compatible output.

mod archive;
mod binxml;
mod bytes;
mod cfb;
mod compression;
mod datetime;
mod engine;
mod ese;
mod formatters;
mod msie_zones;
mod ntfs;
mod output;
mod parsers;
mod pe;
mod plist;
mod presets;
mod regf;
mod sqlite;
mod system;
mod text;
mod value;
mod vfs;
mod windows_tables;
mod winevt_rc;

use anyhow::{bail, Context, Result};
use archive::ArchiveFileSystem;
use clap::Parser;
use engine::{App, Hasher, Options, ParserFilter};
use output::{Format, Sink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use vfs::{DerivedFileSystem, Entry, FileSystem, Kind, OsFileSystem};

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Extracts a super timeline from directories, archives and files.
#[derive(Parser)]
#[command(version, about)]
struct Arguments {
    /// File or directory to process.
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

    /// Do not print a summary.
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

/// Opens the source: a directory, an archive or another file.
fn open_source(path: &Path) -> Result<Entry> {
    let file = OsFileSystem::new(path).lookup(&path.to_string_lossy()).context("unable to open source")?;
    if file.kind == Kind::Directory {
        return Ok(file);
    }
    let data = file.read().context("unable to read source")?;
    let (container, data) = match compression::decompress_stream(&data) {
        Some((type_indicator, content)) => {
            let content = DerivedFileSystem::entry(&file, type_indicator, content.context("unable to decompress source")?);
            let data = content.read()?;
            (content, data)
        }
        None => (file.clone(), data),
    };
    if archive::archive_type(&data).is_none() {
        return Ok(file);
    }
    ArchiveFileSystem::open(&container, Arc::new(data)).context("unable to read archive")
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
    let root = open_source(&source)?;
    let systems = system::find_systems(&root);
    for system in systems.iter().filter(|system| !arguments.quiet && (system.is_image || arguments.timezone.is_none())) {
        if let Some(time_zone) = system.time_zone {
            eprintln!("{}: local times are in time zone {}", system.root.path, time_zone);
        }
    }
    let mut names = arguments.parsers.clone();
    // Like Plaso, only the operating system at the root of a directory or disk image determines the presets.
    let is_archive = matches!(root.fs.type_indicator(), "TAR" | "ZIP");
    if let Some(system) = systems.iter().find(|system| names.is_empty() && system.root.path == root.path && !is_archive) {
        names.extend(system.presets().into_iter().map(str::to_owned));
        if !names.is_empty() && !arguments.quiet {
            eprintln!("{} detected, using presets: {} (--parsers all for all parsers)", system.family, names.join(", "));
        }
    }
    let parser_filter = parser_filter(&names);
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
            log,
        },
        files: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        warnings: AtomicU64::new(0),
    };

    app.process_tree(root);

    let extracted = started.elapsed();
    let App { sink, files, bytes, warnings, options, .. } = app;
    if let Some(log) = options.log {
        use std::io::Write;
        log.into_inner().unwrap().flush()?;
    }
    let events = sink.finish(&mut *output)?;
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
