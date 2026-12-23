//! Child process management for `winws2.exe` and `sing-box.exe`.
//! Children are started hidden, attached to the service-wide Job Object
//! (`KILL_ON_JOB_CLOSE`), and their recent output is kept for diagnostics.

use std::collections::VecDeque;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;

#[cfg(windows)]
use crate::supervisor::ChildJobObject;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TAIL_LINES: usize = 60;

pub struct ManagedProcess {
    pub pid: u32,
    child: Child,
    tail: Arc<Mutex<VecDeque<String>>>,
    ready_rx: watch::Receiver<bool>,
}

fn push_tail(tail: &Arc<Mutex<VecDeque<String>>>, line: String) {
    if let Ok(mut t) = tail.lock() {
        if t.len() >= TAIL_LINES {
            t.pop_front();
        }
        t.push_back(line);
    }
}

impl ManagedProcess {
    /// Spawns `exe` with a fixed argv. `ready_marker` is a stdout/stderr substring that
    /// signals readiness (e.g. winws2 prints `windivert initialized`).
    pub fn spawn(
        exe: &Path,
        args: &[String],
        cwd: &Path,
        #[cfg(windows)] job: Option<&ChildJobObject>,
        ready_marker: Option<&'static str>,
    ) -> std::io::Result<Self> {
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        #[cfg(not(windows))]
        let _ = CREATE_NO_WINDOW;

        let mut child = cmd.spawn()?;
        let pid = child.id().unwrap_or(0);

        #[cfg(windows)]
        if job.is_some_and(|job| !job.assign(&child)) {
            tracing::warn!("process {pid} is not tied to the service and may outlive it");
        }

        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let (ready_tx, ready_rx) = watch::channel(false);
        let ready_tx = Arc::new(ready_tx);

        // Read raw bytes and decode lossily: a non-UTF-8 line must not stop the reader (the child
        // would then block or die on a full/closed pipe).
        fn pump<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
            r: R,
            tail: Arc<Mutex<VecDeque<String>>>,
            tx: Arc<watch::Sender<bool>>,
            marker: Option<&'static str>,
        ) {
            tokio::spawn(async move {
                let mut reader = BufReader::new(r);
                let mut buf = Vec::with_capacity(256);
                loop {
                    buf.clear();
                    match reader.read_until(b'\n', &mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let line = String::from_utf8_lossy(&buf).trim_end().to_string();
                            if marker.map(|m| line.contains(m)).unwrap_or(false) {
                                let _ = tx.send(true);
                            }
                            push_tail(&tail, line);
                        }
                    }
                }
            });
        }
        if let Some(out) = child.stdout.take() {
            pump(out, Arc::clone(&tail), Arc::clone(&ready_tx), ready_marker);
        }
        if let Some(err) = child.stderr.take() {
            pump(err, Arc::clone(&tail), Arc::clone(&ready_tx), ready_marker);
        }

        Ok(Self {
            pid,
            child,
            tail,
            ready_rx,
        })
    }

    /// Waits until the ready marker appears or `max_wait` passes. Returns `false` if the
    /// process exited in the meantime (bad arguments, driver failure, ...).
    pub async fn wait_ready(&mut self, max_wait: Duration) -> bool {
        let mut rx = self.ready_rx.clone();
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            if *rx.borrow() {
                return self.is_running();
            }
            if !self.is_running() {
                return false;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                // Cygwin may buffer stdout when it is a pipe: alive after the grace period == ready.
                return self.is_running();
            }
            let step = (deadline - now).min(Duration::from_millis(100));
            let _ = tokio::time::timeout(step, rx.changed()).await;
        }
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// `Some(exit code)` once the process has exited.
    pub fn exit_code(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            Ok(None) => None,
            Err(_) => Some(-1),
        }
    }

    pub fn tail(&self) -> Vec<String> {
        self.tail
            .lock()
            .map(|t| t.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn kill(mut self) {
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
    }
}
