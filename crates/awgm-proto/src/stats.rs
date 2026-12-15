use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use portable_atomic::AtomicU64;

use serde::Serialize;
use tokio::sync::{Notify, broadcast};

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    #[serde(rename = "type")]
    pub level: String,
    pub payload: String,
}

/// Non-blocking ring broadcaster powering Clash API `GET /logs` (HTTP & WebSocket).
#[derive(Debug, Clone)]
pub struct LogBroadcaster {
    tx: broadcast::Sender<LogEntry>,
}

impl Default for LogBroadcaster {
    fn default() -> Self {
        Self::new(256)
    }
}

impl LogBroadcaster {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish(&self, level: &str, payload: String) {
        if self.tx.receiver_count() > 0 {
            let _ = self.tx.send(LogEntry {
                level: level.to_string(),
                payload,
            });
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionMeta {
    pub network: String,
    #[serde(rename = "type")]
    pub conn_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(rename = "sourcePort")]
    pub source_port: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(rename = "destinationPort")]
    pub destination_port: String,
    pub host: String,
}

#[derive(Debug)]
pub struct ActiveConnection {
    pub id: u64,
    pub metadata: ConnectionMeta,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub start: String,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    closed: AtomicBool,
    close_notify: Notify,
}

impl ActiveConnection {
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub async fn wait_closed(&self) {
        let notified = self.close_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_closed() {
            return;
        }
        notified.await;
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        ConnectionSnapshot {
            id: self.id.to_string(),
            metadata: self.metadata.clone(),
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
            start: self.start.clone(),
            chains: self.chains.clone(),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub metadata: ConnectionMeta,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionsReport {
    #[serde(rename = "downloadTotal")]
    pub download_total: u64,
    #[serde(rename = "uploadTotal")]
    pub upload_total: u64,
    pub connections: Vec<ConnectionSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryInfo {
    pub inuse: u64,
    pub oslimit: u64,
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct CachePadded<T>(T);

#[derive(Debug, Default)]
pub struct StatsRegistry {
    next_id: CachePadded<AtomicU64>,
    upload_total: CachePadded<AtomicU64>,
    download_total: CachePadded<AtomicU64>,
    active: RwLock<HashMap<u64, Arc<ActiveConnection>>>,
}

impl StatsRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: CachePadded(AtomicU64::new(1)),
            upload_total: CachePadded(AtomicU64::new(0)),
            download_total: CachePadded(AtomicU64::new(0)),
            active: RwLock::new(HashMap::new()),
        })
    }

    pub fn register(
        &self,
        metadata: ConnectionMeta,
        chains: Vec<String>,
        rule: String,
        rule_payload: String,
    ) -> Arc<ActiveConnection> {
        let id = self.next_id.0.fetch_add(1, Ordering::Relaxed);
        let conn = Arc::new(ActiveConnection {
            id,
            metadata,
            chains,
            rule,
            rule_payload,
            start: now_rfc3339(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });
        if let Ok(mut map) = self.active.write() {
            map.insert(id, Arc::clone(&conn));
        }
        conn
    }

    pub fn unregister(&self, id: u64) {
        if let Ok(mut map) = self.active.write() {
            map.remove(&id);
        }
    }

    pub fn add_upload(&self, conn: &ActiveConnection, bytes: u64) {
        if bytes == 0 {
            return;
        }
        conn.upload.fetch_add(bytes, Ordering::Relaxed);
        self.upload_total.0.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_download(&self, conn: &ActiveConnection, bytes: u64) {
        if bytes == 0 {
            return;
        }
        conn.download.fetch_add(bytes, Ordering::Relaxed);
        self.download_total.0.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload_total.0.load(Ordering::Relaxed),
            self.download_total.0.load(Ordering::Relaxed),
        )
    }

    /// Signals close on every active connection matching `pred`, returning the number closed.
    pub fn close_where<F>(&self, pred: F) -> usize
    where
        F: Fn(&ActiveConnection) -> bool,
    {
        let conns: Vec<Arc<ActiveConnection>> = self
            .active
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        let mut closed = 0usize;
        for c in conns {
            if pred(&c) {
                c.close();
                closed += 1;
            }
        }
        closed
    }

    pub fn snapshot(&self) -> ConnectionsReport {
        let conns = self
            .active
            .read()
            .map(|m| m.values().map(|c| c.snapshot()).collect())
            .unwrap_or_default();
        ConnectionsReport {
            download_total: self.download_total.0.load(Ordering::Relaxed),
            upload_total: self.upload_total.0.load(Ordering::Relaxed),
            connections: conns,
        }
    }

    pub fn close_one(&self, id_str: &str) -> bool {
        let Ok(id) = id_str.parse::<u64>() else {
            return false;
        };
        let conn = self.active.read().ok().and_then(|m| m.get(&id).cloned());
        if let Some(c) = conn {
            c.close();
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) {
        let all: Vec<Arc<ActiveConnection>> = self
            .active
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        for c in all {
            c.close();
        }
    }

    pub fn memory_info() -> MemoryInfo {
        MemoryInfo {
            inuse: read_process_rss_bytes(),
            oslimit: 0,
        }
    }
}

fn read_process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(kb_str) = rest.split_whitespace().next()
                    && let Ok(kb) = kb_str.parse::<u64>()
                {
                    return kb * 1024;
                }
            }
        }
    }
    0
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date from Unix days (Howard Hinnant algorithm) — zero chrono dependency!
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}
