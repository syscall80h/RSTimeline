//! Fast DFIR super timeline generator with Plaso compatible output.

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
mod regf;
mod sqlite;
mod text;
mod value;
mod vfs;
mod windows_tables;
mod winevt_rc;

use anyhow::{bail, Context, Result};
use clap::Parser;
use engine::{App, Hasher, Options, ParserFilter, SystemInfo};
use output::{Format, Sink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use vfs::{FileSystem, OsFileSystem};

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Extracts a super timeline from files and directories.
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

    /// Comma separated parsers or parser/plugin names, prefix with "!" to exclude.
    #[arg(short, long, value_delimiter = ',', allow_hyphen_values = true)]
    parsers: Vec<String>,

    /// Print the names of the available parsers and exit.
    #[arg(long)]
    list_parsers: bool,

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

fn output_format(arguments: &Arguments) -> Format {
    arguments.format.unwrap_or_else(|| match arguments.output.extension().and_then(|e| e.to_str()) {
        Some("csv") => Format::Csv,
        Some("json") => Format::Json,
        _ => Format::Jsonl,
    })
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let mut parser_filter = ParserFilter::default();
    for name in &arguments.parsers {
        match name.strip_prefix('!') {
            Some(name) => parser_filter.exclude.push(name.to_owned()),
            None => parser_filter.include.push(name.to_owned()),
        }
    }
    if arguments.list_parsers {
        for name in parsers::names() {
            println!("{}", name);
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
    let temporary_directory = arguments.temporary_directory.clone().unwrap_or_else(std::env::temp_dir);
    let app = App {
        formatters: formatters::Formatters::load().context("invalid formatter definitions")?,
        resources: Default::default(),
        system: SystemInfo::default(),
        registry: Default::default(),
        sink: Sink::new(
            output_format(&arguments),
            rayon::current_num_threads(),
            arguments.memory << 20,
            temporary_directory,
        ),
        parsers: parsers::all(&parser_filter),
        options: Options {
            hashers: parse_hashers(&arguments.hashers)?,
            hash_size_limit: arguments.hasher_file_size_limit,
            archives: false,
            time_zone: arguments.timezone,
            preferred_year: arguments.year,
            parser_filter,
            log,
        },
        files: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        warnings: AtomicU64::new(0),
    };

    let fs = OsFileSystem::new(&source);
    let root = fs.lookup(&source.to_string_lossy()).context("unable to open source")?;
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
