//! Log essenziale: al massimo 64 KB, poi ricomincia da capo.
//!
//! Chi chiama non deve mai passare chiave, nonce o prove.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::win;

pub const MAX_SIZE: u64 = 64 * 1024;
const REJECT_INTERVAL: Duration = Duration::from_secs(60);

enum Sink {
    File(PathBuf),
    Console,
    Nothing,
}

struct State {
    last_reject: Option<Instant>,
    hidden_rejects: u32,
}

pub struct Log {
    sink: Sink,
    state: Mutex<State>,
}

impl Log {
    fn new(sink: Sink) -> Self {
        Self {
            sink,
            state: Mutex::new(State {
                last_reject: None,
                hidden_rejects: 0,
            }),
        }
    }

    pub fn file(path: PathBuf) -> Self {
        Self::new(Sink::File(path))
    }

    pub fn console() -> Self {
        Self::new(Sink::Console)
    }

    pub fn nothing() -> Self {
        Self::new(Sink::Nothing)
    }

    pub fn line(&self, message: &str) {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.write(message);
    }

    /// Registra un tentativo rifiutato, al massimo una volta al minuto.
    pub fn reject(&self, message: &str, now: Instant) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .last_reject
            .is_some_and(|last| now.saturating_duration_since(last) < REJECT_INTERVAL)
        {
            state.hidden_rejects = state.hidden_rejects.saturating_add(1);
            return;
        }
        state.last_reject = Some(now);
        match std::mem::take(&mut state.hidden_rejects) {
            0 => self.write(message),
            n => self.write(&format!("{message} (altri {n} non registrati)")),
        }
    }

    fn write(&self, message: &str) {
        let line = format!("{} {message}\r\n", win::local_time());
        match &self.sink {
            Sink::Nothing => {}
            Sink::Console => print!("{line}"),
            // Il log non deve mai impedire al servizio di funzionare.
            Sink::File(path) => drop(append(path, &line)),
        }
    }
}

fn append(path: &Path, line: &str) -> std::io::Result<()> {
    // Il file viene creato dall'installazione con i permessi giusti: il
    // servizio può scriverci ma non può crearne altri.
    let mut file = OpenOptions::new().write(true).open(path)?;
    if file.seek(SeekFrom::End(0))? + line.len() as u64 > MAX_SIZE {
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
    }
    file.write_all(line.as_bytes())
}
