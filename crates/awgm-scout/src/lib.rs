pub mod config;
pub mod crypto;
pub mod events;
pub mod masque_probe;
pub mod netpkt;
pub mod selftest;
pub mod wg_probe;

use tokio_util::sync::CancellationToken;

use crate::config::{ScoutConfig, ScoutMode, parse_config_bytes};
use crate::events::ScoutEventWriter;

/// Process exit codes matching `c-core/warpscout/src/main.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ScoutExitCode {
    /// Clean completion or clean signal abort (`SIGINT`/`SIGTERM`/`SIGHUP`).
    Ok = 0,
    /// CLI usage error, selftest failure, invalid stdin/JSON/config, or degenerate key pair.
    ConfigErr = 1,
    /// Runtime/OS error (RNG unavailable, bad `SO_BINDTODEVICE`/`SO_MARK`, `EMFILE` with 0 active sockets).
    RuntimeErr = 2,
    /// Broken stdout pipe / write or flush error.
    StdoutErr = 3,
}

impl ScoutExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Run a full scout session from raw JSON config bytes, emitting NDJSON lines to `writer`.
pub async fn run_scout_from_bytes(
    raw_config: &[u8],
    writer: &ScoutEventWriter,
    cancel: CancellationToken,
) -> ScoutExitCode {
    let cfg = match parse_config_bytes(raw_config) {
        Ok(c) => c,
        Err(e) => {
            if writer.emit_error(&e.to_string()).is_err() {
                return ScoutExitCode::StdoutErr;
            }
            return ScoutExitCode::ConfigErr;
        }
    };
    run_scout(&cfg, writer, cancel).await
}

/// Run a full scout session from a parsed `ScoutConfig`.
pub async fn run_scout(
    cfg: &ScoutConfig,
    writer: &ScoutEventWriter,
    cancel: CancellationToken,
) -> ScoutExitCode {
    // Verify OS CSPRNG availability up-front (matching `main.c:1298`).
    let mut probe_rng = [0u8; 1];
    if crypto::os_random(&mut probe_rng).is_err() {
        if writer
            .emit_error("system random source unavailable")
            .is_err()
        {
            return ScoutExitCode::StdoutErr;
        }
        return ScoutExitCode::RuntimeErr;
    }

    match cfg.mode {
        ScoutMode::Wg => wg_probe::run_wg_scan(cfg, writer, cancel).await,
        ScoutMode::Masque => masque_probe::run_masque_scan(cfg, writer, cancel).await,
    }
}
