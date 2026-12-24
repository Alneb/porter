// SPDX-License-Identifier: AGPL-3.0-or-later
//! State as one JSON file, written atomically.
//!
//! The data the gate keeps is tiny (tens of records), so a database would be
//! all cost: the whole state lives in memory and every change rewrites the file —
//! write a temporary sibling, fsync it, rename it over the old one, fsync the
//! directory. A crash leaves the old file or the new one, never half of each.
//! The file is created 0600: it holds hashes and owner names.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};

/// Read `path`, or `None` if it does not exist yet. Any other error (unreadable,
/// not valid JSON for `T`) is returned: starting with empty state over a file we
/// could not parse would silently drop every record on the next write.
pub fn load<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .with_context(|| format!("{} is not valid state", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Atomically replace `path` with `value` as pretty JSON, mode 0600.
pub fn save<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().context("state path has no file name")?;
    let tmp = dir.join(format!(".{}.tmp", name.to_string_lossy()));
    let mut body = serde_json::to_vec_pretty(value)?;
    body.push(b'\n');
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    // The rename is durable only once the directory entry is.
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Saves from a thread of its own, for state that every request needs: an fsync can take many
/// seconds on a busy disk, and nobody may wait for it. A crash loses the last moments.
pub struct Saver {
    wake: Mutex<Option<SyncSender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

const AGAIN: Duration = Duration::from_secs(5);

impl Saver {
    /// `now` hands out a copy of the state as it is when the write starts.
    pub fn new<T: Serialize>(path: PathBuf, now: impl Fn() -> T + Send + 'static) -> Self {
        // One place: a wake-up that finds it taken is covered by the write still to come.
        let (wake, woken) = sync_channel(1);
        let thread = std::thread::spawn(move || {
            while woken.recv().is_ok() {
                while let Err(e) = save(&path, &now()) {
                    tracing::error!("saving, trying again: {e:#}");
                    if woken.recv_timeout(AGAIN) == Err(RecvTimeoutError::Disconnected) {
                        return;
                    }
                }
            }
        });
        Self {
            wake: Mutex::new(Some(wake)),
            thread: Mutex::new(Some(thread)),
        }
    }

    pub fn soon(&self) {
        if let Some(w) = &*self.wake.lock().unwrap_or_else(PoisonError::into_inner) {
            let _ = w.try_send(());
        }
    }

    /// Write what is left and stop.
    pub fn finish(&self) {
        drop(self.wake.lock().unwrap_or_else(PoisonError::into_inner).take());
        let t = self.thread.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(t) = t {
            let _ = t.join();
        }
    }
}

impl Drop for Saver {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn round_trip_and_mode() {
        let d = std::env::temp_dir().join(format!("store-test-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let p = d.join("state.json");
        assert_eq!(load::<Vec<u32>>(&p).unwrap(), None);
        save(&p, &vec![1u32, 2, 3]).unwrap();
        assert_eq!(load::<Vec<u32>>(&p).unwrap(), Some(vec![1, 2, 3]));
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        fs::write(&p, b"not json").unwrap();
        assert!(load::<Vec<u32>>(&p).is_err(), "a corrupt file must not read as empty");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_saver_writes_the_last_state_and_never_blocks() {
        use std::sync::Arc;
        let d = std::env::temp_dir().join(format!("saver-test-{}", std::process::id()));
        let p = d.join("state.json");
        let v = Arc::new(Mutex::new(0u32));
        let from = v.clone();
        // The folder is missing at first: errors are tried again, not lost.
        let s = Saver::new(p.clone(), move || *from.lock().unwrap());
        s.soon();
        std::thread::sleep(Duration::from_millis(50));
        fs::create_dir_all(&d).unwrap();
        for n in 1..=1000 {
            *v.lock().unwrap() = n;
            s.soon();
        }
        s.finish();
        assert_eq!(load::<u32>(&p).unwrap(), Some(1000));
        fs::remove_dir_all(&d).unwrap();
    }
}
