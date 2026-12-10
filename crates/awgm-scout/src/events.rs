use std::fmt;
use std::io::{self, Write};
use std::sync::Mutex;

use serde::Serialize;

use crate::config::SCOUT_VERSION;

/// Returned when writing or flushing NDJSON output to stdout fails (maps to exit code `3`).
#[derive(Debug)]
pub struct StdoutBroken(pub io::Error);

impl fmt::Display for StdoutBroken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stdout write failed: {}", self.0)
    }
}

impl std::error::Error for StdoutBroken {}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScoutEvent<'a> {
    Start {
        total: u64,
        version: &'a str,
    },
    Progress {
        done: u64,
        total: u64,
        hits: u64,
    },
    Hit {
        endpoint: &'a str,
        handshake_ms: i64,
        ping_ms: i64,
        colo: &'a str,
        loc: &'a str,
        warp: &'a str,
        tg_ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<&'a str>,
    },
    Reject {
        endpoint: &'a str,
        reason: &'a str,
        colo: &'a str,
        loc: &'a str,
        ping_ms: i64,
        handshake_ms: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<&'a str>,
    },
    Done {
        scanned: u64,
        hits: u64,
        elapsed_ms: u64,
        aborted: bool,
    },
    Error {
        message: &'a str,
    },
}

/// Synchronized NDJSON line writer flushing after every event (matching `emit()` in `main.c`).
pub struct ScoutEventWriter {
    sink: Mutex<Box<dyn Write + Send>>,
}

impl ScoutEventWriter {
    pub fn stdout() -> Self {
        Self::new(Box::new(io::stdout()))
    }

    pub fn new(sink: Box<dyn Write + Send>) -> Self {
        Self {
            sink: Mutex::new(sink),
        }
    }

    pub fn emit(&self, ev: &ScoutEvent<'_>) -> Result<(), StdoutBroken> {
        let mut line =
            serde_json::to_string(ev).map_err(|e| StdoutBroken(io::Error::other(e.to_string())))?;
        line.push('\n');
        let mut guard = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        guard.write_all(line.as_bytes()).map_err(StdoutBroken)?;
        guard.flush().map_err(StdoutBroken)?;
        Ok(())
    }

    pub fn emit_start(&self, total: u64) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Start {
            total,
            version: SCOUT_VERSION,
        })
    }

    pub fn emit_progress(&self, done: u64, total: u64, hits: u64) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Progress { done, total, hits })
    }

    pub fn emit_done(
        &self,
        scanned: u64,
        hits: u64,
        elapsed_ms: u64,
        aborted: bool,
    ) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Done {
            scanned,
            hits,
            elapsed_ms,
            aborted,
        })
    }

    pub fn emit_error(&self, message: &str) -> Result<(), StdoutBroken> {
        self.emit(&ScoutEvent::Error { message })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn emits_exact_warpscout_ndjson_schema() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let w = ScoutEventWriter::new(Box::new(SharedBuf(Arc::clone(&buf))));
        w.emit_start(10).unwrap();
        w.emit(&ScoutEvent::Hit {
            endpoint: "162.159.192.1:2408",
            handshake_ms: 42,
            ping_ms: 51,
            colo: "FRA",
            loc: "DE",
            warp: "on",
            tg_ok: true,
            label: None,
            transport: None,
            sni: None,
        })
        .unwrap();
        w.emit_done(1, 1, 95, false).unwrap();

        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let hit: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(hit["type"], "hit");
        assert_eq!(hit["endpoint"], "162.159.192.1:2408");
        assert_eq!(hit["colo"], "FRA");
        assert!(hit.get("label").is_none());
        assert!(hit.get("transport").is_none());
        assert!(hit.get("sni").is_none());
    }
}
