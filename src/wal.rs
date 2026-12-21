//! Bounded `256 MiB` Edge Ring-Buffer Write-Ahead Log (`EdgeRingWal`) with priority backpressure eviction (`M3.029`).

use crate::error::CollectorError;
use mu_observable_ipc::{
    FLAG_HIGH_PRIORITY, MSG_TYPE_ARROW_BENCH_RUNS, MSG_TYPE_ARROW_CAD_DFM,
    MSG_TYPE_ARROW_LOGBERT_ANOMALIES, MSG_TYPE_ARROW_MEDIA_PROVENANCE, MSG_TYPE_ARROW_OTEL_LOGS,
    MSG_TYPE_ARROW_OTEL_METRICS, MSG_TYPE_ARROW_OTEL_SPANS, MSG_TYPE_ARROW_TEST_RUNS,
    MSG_TYPE_ARROW_UX_QOE,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const EWAL_MAGIC: &[u8; 5] = b"EWAL\x02";
const EWAL_RECORD_ENTRY: u8 = 0x01;
const EWAL_HEADER_LEN: usize = EWAL_MAGIC.len() + 8;
const EWAL_FIXED_RECORD_LEN: usize = 1 + 8 + 2 + 4 + 1 + 8 + 1 + 4;
const EWAL_BUF_WRITER_CAP: usize = 256 * 1024;

/// Default maximum Edge WAL capacity in bytes (`256 MiB` = `268_435_456` bytes).
pub const DEFAULT_MAX_WAL_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum retention age in seconds (`24 hours` = `86_400` seconds).
pub const DEFAULT_MAX_AGE_SECS: u64 = 86_400;

/// Default minimum free physical disk space in bytes (`512 MiB` = `536_870_912` bytes).
pub const DEFAULT_MIN_FREE_DISK_BYTES: u64 = 512 * 1024 * 1024;

/// Canonical production Edge WAL path on `mu-observable-collector` nodes.
pub const DEFAULT_WAL_PATH: &str = "/var/lib/mu-observable-collector/wal.duckdb";

/// Resolves the minimum free physical disk space threshold in bytes using `lookup`, preferring
/// `MU_OBSERVABLE_COLLECTOR_MIN_FREE_DISK_BYTES` with fallback to `MUOBSERVE_MIN_FREE_DISK_BYTES`
/// and [`DEFAULT_MIN_FREE_DISK_BYTES`] (`512 MiB`).
pub fn default_min_free_disk_bytes_from_env_with<F>(lookup: F) -> u64
where
    F: FnMut(&str) -> Option<String>,
{
    crate::env_var_first_with(
        &[
            "MU_OBSERVABLE_COLLECTOR_MIN_FREE_DISK_BYTES",
            "MUOBSERVE_MIN_FREE_DISK_BYTES",
        ],
        lookup,
    )
    .and_then(|v| v.parse::<u64>().ok())
    .unwrap_or(DEFAULT_MIN_FREE_DISK_BYTES)
}

/// Resolves the minimum free physical disk space threshold in bytes from
/// `MU_OBSERVABLE_COLLECTOR_MIN_FREE_DISK_BYTES` (fallback `MUOBSERVE_MIN_FREE_DISK_BYTES`),
/// defaulting to [`DEFAULT_MIN_FREE_DISK_BYTES`] (`512 MiB`).
#[must_use]
pub fn default_min_free_disk_bytes_from_env() -> u64 {
    default_min_free_disk_bytes_from_env_with(|k| std::env::var(k).ok())
}

/// Queries available unprivileged physical disk space in bytes via `libc::statvfs`
/// on `path` (or its parent directory when `path` is a file path).
#[cfg(all(unix, not(miri)))]
#[allow(unsafe_code)]
#[must_use]
pub fn available_disk_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let target = if path.is_dir() {
        path
    } else {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    };
    let probe_path = if target.exists() {
        target
    } else {
        Path::new(".")
    };

    let c_path = CString::new(probe_path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `libc::statvfs` populates the zero-initialized `statvfs` struct for a valid NUL-terminated path.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let bavail = stat.f_bavail as u64;
    Some(bavail.saturating_mul(frsize))
}

/// Synthetic fallback for non-Unix targets or Miri isolation.
#[cfg(any(not(unix), miri))]
#[must_use]
pub fn available_disk_bytes(_path: &Path) -> Option<u64> {
    Some(64 * 1024 * 1024 * 1024)
}

/// Priority class governing backpressure eviction order when `EdgeRingWal` reaches `max_wal_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WalSignalPriority {
    /// Debug, trace, and info logs (`severity_number < 13`) — evicted/dropped first under backpressure.
    LowDebugLog = 0,
    /// Standard OpenTelemetry spans and metrics — preserved over debug logs.
    StandardSignal = 1,
    /// Error/warn logs (`severity_number >= 13`), `test_case_runs`, and `benchmark_runs` — highest preservation priority.
    HighCritical = 2,
}

impl WalSignalPriority {
    /// Derives the [`WalSignalPriority`] from the wire `msg_type`, frame `flags`, and whether the batch
    /// contains high-severity records.
    #[must_use]
    pub const fn classify(msg_type: u16, flags: u32, high_severity: bool) -> Self {
        if (flags & FLAG_HIGH_PRIORITY) != 0 {
            return Self::HighCritical;
        }
        match msg_type {
            MSG_TYPE_ARROW_TEST_RUNS
            | MSG_TYPE_ARROW_BENCH_RUNS
            | MSG_TYPE_ARROW_LOGBERT_ANOMALIES => Self::HighCritical,
            MSG_TYPE_ARROW_OTEL_LOGS => {
                if high_severity {
                    Self::HighCritical
                } else {
                    Self::LowDebugLog
                }
            }
            MSG_TYPE_ARROW_OTEL_SPANS
            | MSG_TYPE_ARROW_OTEL_METRICS
            | MSG_TYPE_ARROW_UX_QOE
            | MSG_TYPE_ARROW_CAD_DFM
            | MSG_TYPE_ARROW_MEDIA_PROVENANCE => Self::StandardSignal,
            _ => Self::StandardSignal,
        }
    }
}

/// A single scrubbed Arrow IPC batch buffered in the [`EdgeRingWal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalBatchEntry {
    pub seq_no: u64,
    pub msg_type: u16,
    pub flags: u32,
    pub priority: WalSignalPriority,
    pub created_at_secs: u64,
    pub acked: bool,
    pub payload: Vec<u8>,
}

/// Configuration for [`EdgeRingWal`].
#[derive(Debug, Clone)]
pub struct EdgeRingWalConfig {
    pub storage_path: Option<PathBuf>,
    pub max_wal_bytes: usize,
    pub max_age_secs: u64,
    pub min_free_disk_bytes: u64,
}

impl Default for EdgeRingWalConfig {
    fn default() -> Self {
        Self {
            storage_path: None,
            max_wal_bytes: DEFAULT_MAX_WAL_BYTES,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            min_free_disk_bytes: default_min_free_disk_bytes_from_env(),
        }
    }
}

impl EdgeRingWalConfig {
    /// Sets `min_free_disk_bytes` on this [`EdgeRingWalConfig`].
    #[must_use]
    pub const fn with_min_free_disk_bytes(mut self, min_free_disk_bytes: u64) -> Self {
        self.min_free_disk_bytes = min_free_disk_bytes;
        self
    }
}

/// On-disk snapshot envelope retained for reading legacy JSON WAL files.
#[derive(Debug, Serialize, Deserialize)]
struct PersistedWalState {
    next_seq_no: u64,
    entries: Vec<WalBatchEntry>,
}

const fn priority_to_u8(priority: WalSignalPriority) -> u8 {
    match priority {
        WalSignalPriority::LowDebugLog => 0,
        WalSignalPriority::StandardSignal => 1,
        WalSignalPriority::HighCritical => 2,
    }
}

const fn priority_from_u8(raw: u8) -> Option<WalSignalPriority> {
    match raw {
        0 => Some(WalSignalPriority::LowDebugLog),
        1 => Some(WalSignalPriority::StandardSignal),
        2 => Some(WalSignalPriority::HighCritical),
        _ => None,
    }
}

fn write_ewal_entry<W: Write>(w: &mut W, entry: &WalBatchEntry) -> io::Result<()> {
    let payload_len = u32::try_from(entry.payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "WAL entry payload length exceeds u32::MAX",
        )
    })?;
    w.write_all(&[EWAL_RECORD_ENTRY])?;
    w.write_all(&entry.seq_no.to_le_bytes())?;
    w.write_all(&entry.msg_type.to_le_bytes())?;
    w.write_all(&entry.flags.to_le_bytes())?;
    w.write_all(&[priority_to_u8(entry.priority)])?;
    w.write_all(&entry.created_at_secs.to_le_bytes())?;
    w.write_all(&[u8::from(entry.acked)])?;
    w.write_all(&payload_len.to_le_bytes())?;
    w.write_all(&entry.payload)?;
    Ok(())
}

fn decode_ewal_state(bytes: &[u8]) -> Option<(u64, Vec<WalBatchEntry>)> {
    if bytes.len() < EWAL_HEADER_LEN || &bytes[..EWAL_MAGIC.len()] != EWAL_MAGIC {
        return None;
    }
    let next_seq_no = u64::from_le_bytes(bytes[EWAL_MAGIC.len()..EWAL_HEADER_LEN].try_into().ok()?);
    let mut entries = Vec::new();
    let mut offset = EWAL_HEADER_LEN;
    while offset < bytes.len() {
        if bytes.len() - offset < EWAL_FIXED_RECORD_LEN {
            break;
        }
        let rec = &bytes[offset..];
        if rec[0] != EWAL_RECORD_ENTRY {
            break;
        }
        let seq_no = u64::from_le_bytes(rec[1..9].try_into().ok()?);
        let msg_type = u16::from_le_bytes(rec[9..11].try_into().ok()?);
        let flags = u32::from_le_bytes(rec[11..15].try_into().ok()?);
        let Some(priority) = priority_from_u8(rec[15]) else {
            break;
        };
        let created_at_secs = u64::from_le_bytes(rec[16..24].try_into().ok()?);
        let acked = match rec[24] {
            0 => false,
            1 => true,
            _ => break,
        };
        let payload_len = u32::from_le_bytes(rec[25..29].try_into().ok()?) as usize;
        let payload_end = offset
            .checked_add(EWAL_FIXED_RECORD_LEN)
            .and_then(|start| start.checked_add(payload_len));
        let Some(end) = payload_end else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let payload = bytes[offset + EWAL_FIXED_RECORD_LEN..end].to_vec();
        entries.push(WalBatchEntry {
            seq_no,
            msg_type,
            flags,
            priority,
            created_at_secs,
            acked,
            payload,
        });
        offset = end;
    }
    Some((next_seq_no, entries))
}

/// Bounded node-local ring-buffer WAL storing scrubbed Arrow IPC batches across network partitions.
#[derive(Debug)]
pub struct EdgeRingWal {
    config: EdgeRingWalConfig,
    min_free_disk_bytes: u64,
    next_seq_no: u64,
    used_bytes: usize,
    entries: VecDeque<WalBatchEntry>,
    on_disk_is_ewal: bool,
    evicted_acked_count: u64,
    evicted_expired_count: u64,
    evicted_disk_space_count: u64,
    dropped_low_priority_count: u64,
    disk_write_count: u64,
}

impl EdgeRingWal {
    /// Initializes an [`EdgeRingWal`] from `config`, reloading any existing persisted WAL entries from disk.
    pub fn new(config: EdgeRingWalConfig) -> Result<Self, CollectorError> {
        let min_free_disk_bytes = config.min_free_disk_bytes;
        let mut wal = Self {
            config,
            min_free_disk_bytes,
            next_seq_no: 1,
            used_bytes: 0,
            entries: VecDeque::new(),
            on_disk_is_ewal: false,
            evicted_acked_count: 0,
            evicted_expired_count: 0,
            evicted_disk_space_count: 0,
            dropped_low_priority_count: 0,
            disk_write_count: 0,
        };

        if let Some(ref path) = wal.config.storage_path {
            if path.exists() {
                let bytes = fs::read(path)?;
                if !bytes.is_empty() {
                    let (next_seq_no, loaded_entries, is_ewal) = if bytes.starts_with(EWAL_MAGIC) {
                        if let Some((next_seq, entries)) = decode_ewal_state(&bytes) {
                            (next_seq, entries, true)
                        } else {
                            (1, Vec::new(), false)
                        }
                    } else {
                        let state: PersistedWalState = serde_json::from_slice(&bytes)?;
                        (state.next_seq_no, state.entries, false)
                    };
                    wal.next_seq_no = next_seq_no.max(1);
                    wal.on_disk_is_ewal = is_ewal;
                    for entry in loaded_entries {
                        wal.used_bytes += entry.payload.len();
                        if entry.seq_no >= wal.next_seq_no {
                            wal.next_seq_no = entry.seq_no + 1;
                        }
                        wal.entries.push_back(entry);
                    }
                }
            }
        }

        Ok(wal)
    }

    /// Creates an in-memory [`EdgeRingWal`] with the specified capacity and retention bounds.
    #[must_use]
    pub fn in_memory(max_wal_bytes: usize, max_age_secs: u64) -> Self {
        let min_free_disk_bytes = default_min_free_disk_bytes_from_env();
        Self {
            config: EdgeRingWalConfig {
                storage_path: None,
                max_wal_bytes,
                max_age_secs,
                min_free_disk_bytes,
            },
            min_free_disk_bytes,
            next_seq_no: 1,
            used_bytes: 0,
            entries: VecDeque::new(),
            on_disk_is_ewal: false,
            evicted_acked_count: 0,
            evicted_expired_count: 0,
            evicted_disk_space_count: 0,
            dropped_low_priority_count: 0,
            disk_write_count: 0,
        }
    }

    /// Opens a file-backed [`EdgeRingWal`] at `path`.
    pub fn open(
        path: impl Into<PathBuf>,
        max_wal_bytes: usize,
        max_age_secs: u64,
    ) -> Result<Self, CollectorError> {
        Self::new(EdgeRingWalConfig {
            storage_path: Some(path.into()),
            max_wal_bytes,
            max_age_secs,
            min_free_disk_bytes: default_min_free_disk_bytes_from_env(),
        })
    }

    /// Configures `min_free_disk_bytes` on this [`EdgeRingWal`] instance.
    #[must_use]
    pub const fn with_min_free_disk_bytes(mut self, min_free_disk_bytes: u64) -> Self {
        self.config.min_free_disk_bytes = min_free_disk_bytes;
        self.min_free_disk_bytes = min_free_disk_bytes;
        self
    }

    /// Appends a scrubbed batch using the current system wall-clock timestamp.
    pub fn append(
        &mut self,
        msg_type: u16,
        flags: u32,
        priority: WalSignalPriority,
        payload: Vec<u8>,
    ) -> Result<Option<u64>, CollectorError> {
        self.append_at(msg_type, flags, priority, payload, now_unix_secs())
    }

    /// Appends a scrubbed batch at `now_secs`, enforcing strict FIFO eviction by TTL (`max_age_secs`),
    /// physical disk space (`min_free_disk_bytes`), and `max_wal_bytes`.
    ///
    /// Returns `Ok(Some(seq_no))` when the batch is persisted, or `Ok(None)` if the incoming batch
    /// is low-priority (`LowDebugLog`) and dropped under backpressure to preserve higher-priority batches.
    pub fn append_at(
        &mut self,
        msg_type: u16,
        flags: u32,
        priority: WalSignalPriority,
        payload: Vec<u8>,
        now_secs: u64,
    ) -> Result<Option<u64>, CollectorError> {
        let batch_len = payload.len();
        if batch_len > self.config.max_wal_bytes {
            return Err(CollectorError::WalCapacityExceeded(format!(
                "Single batch size ({batch_len} bytes) exceeds max_wal_bytes ({} bytes)",
                self.config.max_wal_bytes
            )));
        }

        let mut evicted_any = false;

        // Step 1: Strict FIFO eviction of expired batches from the front by timestamp.
        while let Some(front) = self.entries.front() {
            if now_secs.saturating_sub(front.created_at_secs) > self.config.max_age_secs {
                if let Some(removed) = self.entries.pop_front() {
                    self.used_bytes = self.used_bytes.saturating_sub(removed.payload.len());
                    self.evicted_expired_count += 1;
                    evicted_any = true;
                }
            } else {
                break;
            }
        }

        // Prune acknowledged and any remaining expired batches when space is needed.
        if self.used_bytes + batch_len > self.config.max_wal_bytes {
            evicted_any |= self.evict_acknowledged() > 0;
        }
        if self.used_bytes + batch_len > self.config.max_wal_bytes {
            evicted_any |= self.evict_expired(now_secs) > 0;
        }

        // Step 2: Strict FIFO eviction when available physical disk space is below `min_free_disk_bytes`.
        // Evicts oldest entries from `front` until space is recovered or only the incoming entry remains.
        if self.is_disk_space_below_threshold() {
            evicted_any |= self.evict_acknowledged() > 0;
            while !self.entries.is_empty() && self.is_disk_space_below_threshold() {
                if let Some(removed) = self.entries.pop_front() {
                    self.used_bytes = self.used_bytes.saturating_sub(removed.payload.len());
                    self.evicted_disk_space_count += 1;
                    evicted_any = true;
                    if removed.priority == WalSignalPriority::LowDebugLog {
                        self.dropped_low_priority_count += 1;
                    }
                }
            }
        }

        // Step 3: Capacity & priority-aware FIFO eviction when `used_bytes + batch_len > max_wal_bytes`.
        if self.used_bytes + batch_len > self.config.max_wal_bytes {
            if priority == WalSignalPriority::LowDebugLog {
                // Incoming debug log may only evict older LowDebugLog entries, never spans/metrics/errors/tests/benchmarks.
                let reclaimable_low: usize = self
                    .entries
                    .iter()
                    .filter(|e| e.priority == WalSignalPriority::LowDebugLog)
                    .map(|e| e.payload.len())
                    .sum();
                let available_after_low =
                    self.config.max_wal_bytes.saturating_sub(self.used_bytes) + reclaimable_low;
                if available_after_low < batch_len {
                    self.dropped_low_priority_count += 1;
                    return Ok(None);
                }
                while self.used_bytes + batch_len > self.config.max_wal_bytes {
                    if !self.evict_oldest_with_priority(WalSignalPriority::LowDebugLog) {
                        self.dropped_low_priority_count += 1;
                        return Ok(None);
                    }
                    evicted_any = true;
                }
            } else {
                // Evict oldest LowDebugLog entries first if present, then strict FIFO (`pop_front()`).
                while self.used_bytes + batch_len > self.config.max_wal_bytes {
                    if self.evict_oldest_with_priority(WalSignalPriority::LowDebugLog) {
                        evicted_any = true;
                        continue;
                    }
                    if let Some(removed) = self.entries.pop_front() {
                        self.used_bytes = self.used_bytes.saturating_sub(removed.payload.len());
                        evicted_any = true;
                    } else {
                        break;
                    }
                }
            }
        }

        let seq_no = self.next_seq_no;
        self.next_seq_no += 1;
        let effective_flags = if priority == WalSignalPriority::HighCritical {
            flags | FLAG_HIGH_PRIORITY
        } else {
            flags
        };

        self.used_bytes += batch_len;
        self.entries.push_back(WalBatchEntry {
            seq_no,
            msg_type,
            flags: effective_flags,
            priority,
            created_at_secs: now_secs,
            acked: false,
            payload,
        });

        if !evicted_any && self.on_disk_is_ewal {
            self.append_entry_to_disk()?;
        } else {
            self.persist_to_disk()?;
        }
        Ok(Some(seq_no))
    }

    /// Marks the batch with `seq_no` as acknowledged (`acked = true`).
    pub fn acknowledge(&mut self, seq_no: u64) -> Result<bool, CollectorError> {
        let mut found = false;
        for entry in &mut self.entries {
            if entry.seq_no == seq_no {
                entry.acked = true;
                found = true;
                break;
            }
        }
        if found {
            self.persist_to_disk()?;
        }
        Ok(found)
    }

    /// Marks `seq_no` as acknowledged and immediately truncates all acknowledged batches from the WAL,
    /// writing to disk at most once and truncating the WAL file to 0 bytes when empty.
    pub fn acknowledge_and_truncate(&mut self, seq_no: u64) -> Result<bool, CollectorError> {
        let mut found = false;
        for entry in &mut self.entries {
            if entry.seq_no == seq_no {
                entry.acked = true;
                found = true;
                break;
            }
        }
        if found {
            self.evict_acknowledged();
            self.persist_to_disk()?;
        }
        Ok(found)
    }

    /// Truncates all acknowledged batches (`acked == true`) and persists the updated WAL state.
    pub fn truncate_acknowledged(&mut self) -> Result<usize, CollectorError> {
        let removed = self.evict_acknowledged();
        if removed > 0 {
            self.persist_to_disk()?;
        }
        Ok(removed)
    }

    /// Prunes batches older than `max_age_secs` relative to `now_secs`.
    pub fn prune_expired(&mut self, now_secs: u64) -> Result<usize, CollectorError> {
        let removed = self.evict_expired(now_secs);
        if removed > 0 {
            self.persist_to_disk()?;
        }
        Ok(removed)
    }

    /// Marks `seq_no` as acknowledged in memory without persisting to disk.
    /// Returns `true` when the entry exists and transitioned from unacknowledged to acknowledged.
    pub fn mark_acknowledged_in_memory(&mut self, seq_no: u64) -> bool {
        for entry in &mut self.entries {
            if entry.seq_no == seq_no {
                let newly_marked = !entry.acked;
                entry.acked = true;
                return newly_marked;
            }
        }
        false
    }

    /// Returns `true` if at least one unacknowledged batch is buffered.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.entries.iter().any(|e| !e.acked)
    }

    /// Returns up to `max_batches` unacknowledged batches in ascending sequence order.
    #[must_use]
    pub fn next_pending_chunk(&self, max_batches: usize) -> Vec<WalBatchEntry> {
        self.entries
            .iter()
            .filter(|e| !e.acked)
            .take(max_batches.max(1))
            .cloned()
            .collect()
    }

    /// Returns all unacknowledged (`!acked`) batches in ascending sequence order.
    #[must_use]
    pub fn pending_batches(&self) -> Vec<WalBatchEntry> {
        self.entries.iter().filter(|e| !e.acked).cloned().collect()
    }

    /// Returns all entries currently stored in the ring buffer (both pending and acknowledged).
    #[must_use]
    pub fn all_entries(&self) -> Vec<WalBatchEntry> {
        self.entries.iter().cloned().collect()
    }

    /// Total payload bytes currently buffered in the WAL.
    #[must_use]
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Configured maximum WAL byte ceiling.
    #[must_use]
    pub const fn max_wal_bytes(&self) -> usize {
        self.config.max_wal_bytes
    }

    /// Configured minimum free physical disk bytes threshold.
    #[must_use]
    pub const fn min_free_disk_bytes(&self) -> u64 {
        self.min_free_disk_bytes
    }

    /// Number of batches currently in the WAL.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the WAL contains no batches.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Next monotonically increasing sequence number to be assigned.
    #[must_use]
    pub const fn next_seq_no(&self) -> u64 {
        self.next_seq_no
    }

    /// Count of low-priority debug log batches dropped or evicted due to backpressure.
    #[must_use]
    pub const fn dropped_low_priority_count(&self) -> u64 {
        self.dropped_low_priority_count
    }

    /// Count of acknowledged batches evicted.
    #[must_use]
    pub const fn evicted_acked_count(&self) -> u64 {
        self.evicted_acked_count
    }

    /// Count of expired batches evicted.
    #[must_use]
    pub const fn evicted_expired_count(&self) -> u64 {
        self.evicted_expired_count
    }

    /// Count of batches evicted due to available physical disk space falling below `min_free_disk_bytes`.
    #[must_use]
    pub const fn evicted_disk_space_count(&self) -> u64 {
        self.evicted_disk_space_count
    }

    /// Count of disk write/truncation operations performed by this WAL instance.
    #[must_use]
    pub const fn disk_write_count(&self) -> u64 {
        self.disk_write_count
    }

    /// Optional disk path backing this WAL.
    #[must_use]
    pub fn storage_path(&self) -> Option<&Path> {
        self.config.storage_path.as_deref()
    }

    fn is_disk_space_below_threshold(&self) -> bool {
        if self.min_free_disk_bytes == 0 {
            return false;
        }
        let probe_path = match self.config.storage_path.as_deref() {
            Some(path) => Some(path),
            None if self.min_free_disk_bytes > DEFAULT_MIN_FREE_DISK_BYTES => Some(Path::new(".")),
            None => None,
        };
        let Some(path) = probe_path else {
            return false;
        };
        available_disk_bytes(path).is_some_and(|avail| avail < self.min_free_disk_bytes)
    }

    fn evict_acknowledged(&mut self) -> usize {
        let mut removed = 0usize;
        let mut retained = VecDeque::with_capacity(self.entries.len());
        while let Some(entry) = self.entries.pop_front() {
            if entry.acked {
                self.used_bytes = self.used_bytes.saturating_sub(entry.payload.len());
                self.evicted_acked_count += 1;
                removed += 1;
            } else {
                retained.push_back(entry);
            }
        }
        self.entries = retained;
        removed
    }

    fn evict_expired(&mut self, now_secs: u64) -> usize {
        let mut removed = 0usize;
        let max_age = self.config.max_age_secs;
        let mut retained = VecDeque::with_capacity(self.entries.len());
        while let Some(entry) = self.entries.pop_front() {
            if now_secs.saturating_sub(entry.created_at_secs) > max_age {
                self.used_bytes = self.used_bytes.saturating_sub(entry.payload.len());
                self.evicted_expired_count += 1;
                removed += 1;
            } else {
                retained.push_back(entry);
            }
        }
        self.entries = retained;
        removed
    }

    fn evict_oldest_with_priority(&mut self, target: WalSignalPriority) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.priority == target) {
            if let Some(removed) = self.entries.remove(pos) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.payload.len());
                if target == WalSignalPriority::LowDebugLog {
                    self.dropped_low_priority_count += 1;
                }
                return true;
            }
        }
        false
    }

    fn append_entry_to_disk(&mut self) -> Result<(), CollectorError> {
        let Some(ref path) = self.config.storage_path else {
            return Ok(());
        };
        let Some(entry) = self.entries.back() else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        self.disk_write_count += 1;
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let mut writer = BufWriter::with_capacity(EWAL_BUF_WRITER_CAP, file);
        write_ewal_entry(&mut writer, entry)?;
        writer.flush()?;
        Ok(())
    }

    fn persist_to_disk(&mut self) -> Result<(), CollectorError> {
        let Some(ref path) = self.config.storage_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        self.disk_write_count += 1;
        if self.entries.is_empty() {
            let _ = fs::File::create(path)?;
            self.on_disk_is_ewal = false;
            return Ok(());
        }
        let tmp_path = path.with_extension("duckdb.tmp");
        let file = fs::File::create(&tmp_path)?;
        let mut writer = BufWriter::with_capacity(EWAL_BUF_WRITER_CAP, file);
        writer.write_all(EWAL_MAGIC)?;
        writer.write_all(&self.next_seq_no.to_le_bytes())?;
        for entry in &self.entries {
            write_ewal_entry(&mut writer, entry)?;
        }
        writer.flush()?;
        drop(writer);
        fs::rename(&tmp_path, path)?;
        self.on_disk_is_ewal = true;
        Ok(())
    }
}

/// Returns the current UNIX timestamp in seconds.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_default_wal_constants_256_mib() {
        assert_eq!(DEFAULT_MAX_WAL_BYTES, 256 * 1024 * 1024);
        assert_eq!(DEFAULT_MAX_AGE_SECS, 86_400);
        assert_eq!(
            DEFAULT_WAL_PATH,
            "/var/lib/mu-observable-collector/wal.duckdb"
        );
    }

    #[test]
    fn test_min_free_disk_bytes_env_precedence() {
        use std::collections::HashMap;

        let empty: HashMap<&str, &str> = HashMap::new();
        assert_eq!(
            default_min_free_disk_bytes_from_env_with(|k| empty.get(k).map(|v| (*v).to_string())),
            DEFAULT_MIN_FREE_DISK_BYTES
        );

        let legacy: HashMap<&str, &str> =
            HashMap::from([("MUOBSERVE_MIN_FREE_DISK_BYTES", "1048576")]);
        assert_eq!(
            default_min_free_disk_bytes_from_env_with(|k| legacy.get(k).map(|v| (*v).to_string())),
            1_048_576
        );

        let both: HashMap<&str, &str> = HashMap::from([
            ("MU_OBSERVABLE_COLLECTOR_MIN_FREE_DISK_BYTES", "2097152"),
            ("MUOBSERVE_MIN_FREE_DISK_BYTES", "1048576"),
        ]);
        assert_eq!(
            default_min_free_disk_bytes_from_env_with(|k| both.get(k).map(|v| (*v).to_string())),
            2_097_152
        );
    }

    #[test]
    fn test_wal_evicts_acknowledged_and_expired_first() {
        let mut wal = EdgeRingWal::in_memory(100, 60);

        let s1 = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                vec![1u8; 40],
                1000,
            )
            .expect("append s1")
            .expect("seq 1");
        let _s2 = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                vec![2u8; 40],
                1000,
            )
            .expect("append s2")
            .expect("seq 2");

        // Mark s1 as acknowledged (without truncating yet)
        wal.acknowledge(s1).expect("ack s1");
        assert_eq!(wal.used_bytes(), 80);

        // Appending 40 bytes exceeds 100 bytes -> must evict acknowledged s1 first
        let s3 = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                vec![3u8; 40],
                1010,
            )
            .expect("append s3")
            .expect("seq 3");
        assert_eq!(s3, 3);
        assert_eq!(wal.evicted_acked_count(), 1);
        assert_eq!(wal.len(), 2);

        // Advance time past max_age_secs (60s) so s2 (created at 1000) expires at 1065
        let s4 = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                vec![4u8; 40],
                1065,
            )
            .expect("append s4")
            .expect("seq 4");
        assert_eq!(s4, 4);
        assert_eq!(wal.evicted_expired_count(), 1);
        let pending = wal.pending_batches();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].seq_no, 3);
        assert_eq!(pending[1].seq_no, 4);
    }

    #[test]
    fn test_wal_priority_backpressure_drops_debug_logs_before_errors_tests_and_benchmarks() {
        let mut wal = EdgeRingWal::in_memory(120, 86_400);

        // 1. Enqueue a low-priority debug log batch (40 bytes)
        let debug_seq = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_LOGS,
                0,
                WalSignalPriority::LowDebugLog,
                vec![0xAA; 40],
                2000,
            )
            .expect("append debug")
            .expect("seq 1");
        assert_eq!(debug_seq, 1);

        // 2. Enqueue a high-priority error log batch (40 bytes)
        let err_seq = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_LOGS,
                FLAG_HIGH_PRIORITY,
                WalSignalPriority::HighCritical,
                vec![0xBB; 40],
                2001,
            )
            .expect("append error log")
            .expect("seq 2");
        assert_eq!(err_seq, 2);

        // 3. Enqueue a high-priority test_case_runs batch (40 bytes) -> WAL is now at 120 / 120 bytes
        let test_seq = wal
            .append_at(
                MSG_TYPE_ARROW_TEST_RUNS,
                FLAG_HIGH_PRIORITY,
                WalSignalPriority::HighCritical,
                vec![0xCC; 40],
                2002,
            )
            .expect("append test runs")
            .expect("seq 3");
        assert_eq!(test_seq, 3);
        assert_eq!(wal.used_bytes(), 120);

        // 4. Enqueue a high-priority benchmark_runs batch (40 bytes) -> must evict debug_seq (1), preserving err_seq (2) & test_seq (3)!
        let bench_seq = wal
            .append_at(
                MSG_TYPE_ARROW_BENCH_RUNS,
                FLAG_HIGH_PRIORITY,
                WalSignalPriority::HighCritical,
                vec![0xDD; 40],
                2003,
            )
            .expect("append benchmark runs")
            .expect("seq 4");
        assert_eq!(bench_seq, 4);
        assert_eq!(wal.used_bytes(), 120);

        let pending_seqs: Vec<u64> = wal
            .pending_batches()
            .into_iter()
            .map(|b| b.seq_no)
            .collect();
        assert_eq!(pending_seqs, vec![2, 3, 4]);

        // 5. Now WAL is 100% full of HighCritical batches (seqs 2, 3, 4).
        // Attempt to append a LowDebugLog batch -> must be dropped (`Ok(None)`) without evicting any HighCritical batch!
        let dropped = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_LOGS,
                0,
                WalSignalPriority::LowDebugLog,
                vec![0xEE; 40],
                2004,
            )
            .expect("append low debug under full critical WAL");
        assert_eq!(dropped, None);
        assert_eq!(wal.dropped_low_priority_count(), 2);
        let still_pending: Vec<u64> = wal
            .pending_batches()
            .into_iter()
            .map(|b| b.seq_no)
            .collect();
        assert_eq!(still_pending, vec![2, 3, 4]);
    }

    #[test]
    fn test_wal_disk_persistence_and_reload() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("wal.duckdb");

        {
            let mut wal = EdgeRingWal::open(&wal_path, 1024, 3600).expect("open wal");
            let s1 = wal
                .append_at(
                    MSG_TYPE_ARROW_TEST_RUNS,
                    FLAG_HIGH_PRIORITY,
                    WalSignalPriority::HighCritical,
                    b"batch-1".to_vec(),
                    500,
                )
                .unwrap()
                .unwrap();
            let _s2 = wal
                .append_at(
                    MSG_TYPE_ARROW_BENCH_RUNS,
                    FLAG_HIGH_PRIORITY,
                    WalSignalPriority::HighCritical,
                    b"batch-2".to_vec(),
                    501,
                )
                .unwrap()
                .unwrap();
            wal.acknowledge_and_truncate(s1)
                .expect("ack and truncate s1");
        }

        let reloaded = EdgeRingWal::open(&wal_path, 1024, 3600).expect("reload wal");
        let pending = reloaded.pending_batches();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].seq_no, 2);
        assert_eq!(pending[0].payload, b"batch-2");
        assert_eq!(reloaded.next_seq_no(), 3);
    }

    #[test]
    fn test_wal_strict_fifo_eviction_by_ttl_max_wal_bytes_and_min_free_disk_bytes() {
        assert_eq!(DEFAULT_MIN_FREE_DISK_BYTES, 512 * 1024 * 1024);

        // 1. Strict FIFO eviction by TTL even when under max_wal_bytes
        let mut wal = EdgeRingWal::in_memory(1024, 30);
        wal.append_at(
            MSG_TYPE_ARROW_OTEL_SPANS,
            0,
            WalSignalPriority::StandardSignal,
            vec![1u8; 32],
            100,
        )
        .unwrap();
        wal.append_at(
            MSG_TYPE_ARROW_OTEL_SPANS,
            0,
            WalSignalPriority::StandardSignal,
            vec![2u8; 32],
            120,
        )
        .unwrap();
        // At t=135, seq 1 (created at 100) is expired (135 - 100 = 35 > 30), seq 2 is still valid
        wal.append_at(
            MSG_TYPE_ARROW_OTEL_SPANS,
            0,
            WalSignalPriority::StandardSignal,
            vec![3u8; 32],
            135,
        )
        .unwrap();
        assert_eq!(wal.evicted_expired_count(), 1);
        let seqs: Vec<u64> = wal
            .pending_batches()
            .into_iter()
            .map(|e| e.seq_no)
            .collect();
        assert_eq!(seqs, vec![2, 3]);

        // 2. Strict FIFO eviction by max_wal_bytes
        let mut cap_wal = EdgeRingWal::in_memory(80, 3600);
        for i in 1..=3u64 {
            cap_wal
                .append_at(
                    MSG_TYPE_ARROW_OTEL_SPANS,
                    0,
                    WalSignalPriority::StandardSignal,
                    vec![i as u8; 40],
                    200 + i,
                )
                .unwrap();
        }
        let cap_seqs: Vec<u64> = cap_wal
            .pending_batches()
            .into_iter()
            .map(|e| e.seq_no)
            .collect();
        assert_eq!(cap_seqs, vec![2, 3]);

        // 3. Strict FIFO eviction when available disk space is below min_free_disk_bytes
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("wal_disk_pressure.duckdb");
        assert!(available_disk_bytes(&wal_path).is_some());

        let mut disk_wal = EdgeRingWal::open(&wal_path, 4096, 3600)
            .expect("open disk wal")
            .with_min_free_disk_bytes(u64::MAX);
        assert_eq!(disk_wal.min_free_disk_bytes(), u64::MAX);

        disk_wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                vec![0x11; 32],
                300,
            )
            .unwrap();
        disk_wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                vec![0x22; 32],
                301,
            )
            .unwrap();

        // Because available_disk_bytes < u64::MAX, oldest entry (seq 1) is evicted from front
        // and only the incoming entry (seq 2) remains.
        assert_eq!(disk_wal.evicted_disk_space_count(), 1);
        let remaining = disk_wal.pending_batches();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].seq_no, 2);
    }

    #[test]
    fn test_wal_acknowledge_and_truncate_single_write_and_zero_byte_empty_truncation() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("wal_single_write.duckdb");

        let mut wal = EdgeRingWal::open(&wal_path, 4096, 3600).expect("open wal");
        let s1 = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                b"payload-1".to_vec(),
                1000,
            )
            .unwrap()
            .unwrap();
        let s2 = wal
            .append_at(
                MSG_TYPE_ARROW_OTEL_SPANS,
                0,
                WalSignalPriority::StandardSignal,
                b"payload-2".to_vec(),
                1001,
            )
            .unwrap()
            .unwrap();
        assert_eq!(wal.disk_write_count(), 2);

        // Acknowledge and truncate s1: must write to disk exactly ONCE (disk_write_count: 2 -> 3)
        assert!(wal.acknowledge_and_truncate(s1).unwrap());
        assert_eq!(wal.disk_write_count(), 3);
        assert!(fs::metadata(&wal_path).unwrap().len() > 0);

        // Acknowledge and truncate s2: WAL is now empty -> single write truncates file to 0 bytes
        assert!(wal.acknowledge_and_truncate(s2).unwrap());
        assert_eq!(wal.disk_write_count(), 4);
        assert!(wal.is_empty());
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
    }

    #[test]
    fn test_legacy_json_wal_reloads_and_migrates_to_binary_ewal() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("wal_legacy.duckdb");
        let legacy_state = PersistedWalState {
            next_seq_no: 3,
            entries: vec![
                WalBatchEntry {
                    seq_no: 1,
                    msg_type: MSG_TYPE_ARROW_OTEL_SPANS,
                    flags: 0,
                    priority: WalSignalPriority::StandardSignal,
                    created_at_secs: 1000,
                    acked: false,
                    payload: vec![0xAB; 64],
                },
                WalBatchEntry {
                    seq_no: 2,
                    msg_type: MSG_TYPE_ARROW_OTEL_LOGS,
                    flags: FLAG_HIGH_PRIORITY,
                    priority: WalSignalPriority::HighCritical,
                    created_at_secs: 1001,
                    acked: false,
                    payload: vec![0xCD; 64],
                },
            ],
        };
        let json_bytes = serde_json::to_vec(&legacy_state).unwrap();
        fs::write(&wal_path, &json_bytes).unwrap();

        let mut wal = EdgeRingWal::open(&wal_path, 4096, 86_400).expect("reload legacy JSON wal");
        assert_eq!(wal.len(), 2);
        assert!(wal.has_pending());
        assert!(!wal.on_disk_is_ewal);

        // Appending after legacy reload compacts once into binary EWAL format
        wal.append_at(
            MSG_TYPE_ARROW_OTEL_SPANS,
            0,
            WalSignalPriority::StandardSignal,
            vec![0xEF; 16],
            1002,
        )
        .unwrap();
        assert!(wal.on_disk_is_ewal);
        let migrated_bytes = fs::read(&wal_path).unwrap();
        assert!(migrated_bytes.starts_with(EWAL_MAGIC));
        assert!(migrated_bytes.len() < json_bytes.len());

        // Acking & truncating seq 1 keeps binary EWAL and persists seq 2 and 3
        assert!(wal.acknowledge_and_truncate(1).unwrap());
        let reloaded = EdgeRingWal::open(&wal_path, 4096, 86_400).expect("reload migrated EWAL");
        let seqs: Vec<u64> = reloaded
            .pending_batches()
            .into_iter()
            .map(|e| e.seq_no)
            .collect();
        assert_eq!(seqs, vec![2, 3]);
    }
}
