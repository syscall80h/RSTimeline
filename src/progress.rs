//! Progress bar on the terminal.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_millis(100);
const BAR_WIDTH: usize = 30;

/// Amount of work, of which the total can increase while files are found.
#[derive(Default)]
pub struct Progress {
    total: AtomicU64,
    done: AtomicU64,
    /// Work that is done of files that are not finished.
    partial: AtomicU64,
    files: AtomicU64,
}

impl Progress {
    pub fn add_total(&self, amount: u64) {
        self.total.fetch_add(amount, Relaxed);
    }

    pub fn finish(&self, amount: u64) {
        self.done.fetch_add(amount, Relaxed);
    }

    pub fn finish_file(&self, size: u64) {
        self.finish(size);
        self.files.fetch_add(1, Relaxed);
    }

    /// Reports a part of a large file, which has to be taken back before the file is finished.
    pub fn add_partial(&self, amount: u64) {
        self.partial.fetch_add(amount, Relaxed);
    }

    pub fn remove_partial(&self, amount: u64) {
        self.partial.fetch_sub(amount, Relaxed);
    }

    fn permille(&self) -> u64 {
        let done = self.done.load(Relaxed).saturating_add(self.partial.load(Relaxed));
        match self.total.load(Relaxed) {
            0 => 0,
            total => (done.min(total) as u128 * 1000 / total as u128) as u64,
        }
    }

    fn line(&self, label: &str, permille: u64, elapsed: Duration) -> String {
        let filled = permille as usize * BAR_WIDTH / 1000;
        let bar = "#".repeat(filled) + &"-".repeat(BAR_WIDTH - filled);
        let files = match self.files.load(Relaxed) {
            0 => String::new(),
            files => format!("  {} files", files),
        };
        format!("{:<10} [{}] {:>3}%{}  {}s", label, bar, permille / 10, files, elapsed.as_secs())
    }
}

/// Shows the progress until it is dropped.
pub struct Bar(Option<(Sender<()>, JoinHandle<()>)>);

impl Bar {
    /// Nothing is shown when the output is not a terminal, such as in a log file.
    pub fn show(label: &'static str, progress: &Arc<Progress>, is_enabled: bool) -> Bar {
        if !is_enabled || !std::io::stderr().is_terminal() {
            return Bar(None);
        }
        let (sender, receiver) = channel();
        let progress = progress.clone();
        let thread = std::thread::spawn(move || {
            let started = Instant::now();
            let (mut permille, mut width) = (0, 0);
            while receiver.recv_timeout(INTERVAL) == Err(RecvTimeoutError::Timeout) {
                // The part that is done decreases when more files are found.
                permille = progress.permille().max(permille);
                let line = progress.line(label, permille, started.elapsed());
                width = line.len().max(width);
                // The cursor returns to the start, so that other messages replace the bar.
                let _ = write!(std::io::stderr(), "\r{:<width$}\r", line);
            }
            let _ = write!(std::io::stderr(), "\r{:width$}\r", "");
        });
        Bar(Some((sender, thread)))
    }
}

impl Drop for Bar {
    fn drop(&mut self) {
        if let Some((sender, thread)) = self.0.take() {
            drop(sender);
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_line() {
        let progress = Progress::default();
        assert_eq!(progress.permille(), 0);
        progress.add_total(200);
        progress.finish_file(50);
        progress.add_partial(50);
        assert_eq!(progress.permille(), 500);
        let line = progress.line("Extracting", 500, Duration::from_secs(3));
        assert_eq!(line, "Extracting [###############---------------]  50%  1 files  3s");
        progress.remove_partial(50);
        assert_eq!(progress.permille(), 250);
        // Files can be larger than expected.
        progress.finish(1000);
        assert_eq!(progress.permille(), 1000);
    }
}
