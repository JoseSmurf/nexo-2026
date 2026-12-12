use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::audit::record::compute_record_hash;
use crate::FinalDecision;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub request_id: String,
    pub calc_version: Option<String>,
    pub profile_name: String,
    pub profile_version: String,
    pub timestamp_utc_ms: u64,
    pub user_id: String,
    pub amount_cents: u64,
    pub risk_bps: u16,
    pub final_decision: FinalDecision,
    pub trace: serde_json::Value,
    pub audit_hash: String,
    #[serde(default = "default_hash_algo")]
    pub hash_algo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha3_shadow: Option<String>,
    #[serde(default)]
    pub prev_record_hash: Option<String>,
    #[serde(default)]
    pub record_hash: Option<String>,
}

fn default_hash_algo() -> String {
    "blake3".to_string()
}

fn is_hex_lower_n(s: &str, expected_len: usize) -> bool {
    if s.len() != expected_len {
        return false;
    }
    s.as_bytes()
        .iter()
        .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sync_parent_directory(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent)?;
        dir.sync_all()?;
    }

    Ok(())
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn temp_path_for(path: &Path) -> PathBuf {
    path.with_extension("jsonl.tmp")
}

struct AppendLockGuard {
    path: PathBuf,
    released: bool,
}

impl AppendLockGuard {
    fn acquire(audit_path: &Path) -> io::Result<Self> {
        let lock_path = lock_path_for(audit_path);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&lock_path)
        {
            Ok(file) => {
                drop(file);
                Ok(Self {
                    path: lock_path,
                    released: false,
                })
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "audit append lock file already exists at {}; another writer may be active or a stale lock may remain after an incident",
                    lock_path.display()
                ),
            )),
            Err(err) => Err(err),
        }
    }

    fn release(mut self) -> io::Result<()> {
        fs::remove_file(&self.path).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "audit append completed but failed to release lock file {}: {err}",
                    self.path.display()
                ),
            )
        })?;
        self.released = true;
        Ok(())
    }
}

impl Drop for AppendLockGuard {
    fn drop(&mut self) {
        if !self.released {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_replace_durable(path: &Path, content: &[u8]) -> io::Result<()> {
    let tmp_path = temp_path_for(path);
    let mut tmp_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)?;
    tmp_file.write_all(content)?;
    tmp_file.flush()?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    fs::rename(&tmp_path, path)?;
    sync_parent_directory(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "audit file replaced but parent directory sync failed; treat as durability incident: {e}"
            ),
        )
    })?;

    Ok(())
}

#[derive(Clone)]
pub struct AuditStore {
    inner: Arc<AuditStoreInner>,
}

struct AuditStoreInner {
    path: PathBuf,
    max_records: usize,
    lock: Mutex<()>,
}

impl AuditStore {
    pub fn new(path: impl Into<PathBuf>, max_records: usize) -> Self {
        Self {
            inner: Arc::new(AuditStoreInner {
                path: path.into(),
                max_records,
                lock: Mutex::new(()),
            }),
        }
    }

    pub fn ready(&self) -> io::Result<()> {
        if let Some(parent) = self.inner.path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !self.inner.path.exists() {
            fs::write(&self.inner.path, "")?;
        }
        Ok(())
    }

    pub fn append(&self, record: &AuditRecord) -> io::Result<()> {
        self.append_inner(record).map(|_| ())
    }

    /// Append and refresh the signed chain-tip anchor sidecar
    /// (`<audit>.anchor.json`). The record schema is unchanged; the anchor
    /// proves authorship of the tip, which the hash chain alone cannot.
    pub fn append_signed(
        &self,
        record: &AuditRecord,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> io::Result<()> {
        let (tip, count) = self.append_inner(record)?;
        let anchor =
            crate::audit::anchor::sign_chain_tip(signing_key, &tip, count, record.timestamp_utc_ms);
        let anchor_path = self.anchor_path();
        let body = serde_json::to_string_pretty(&anchor).map_err(io::Error::other)?;
        write_replace_durable(&anchor_path, body.as_bytes())
    }

    pub fn anchor_path(&self) -> PathBuf {
        let mut os = self.inner.path.as_os_str().to_os_string();
        os.push(".anchor.json");
        PathBuf::from(os)
    }

    /// Fail-closed: anchor must exist, match the current tip/count and be
    /// signed by `expected_public_key`.
    pub fn verify_anchor(
        &self,
        expected_public_key: &ed25519_dalek::VerifyingKey,
    ) -> io::Result<()> {
        let content = fs::read_to_string(&self.inner.path)?;
        let mut tip: Option<String> = None;
        let mut count: u64 = 0;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let record: AuditRecord = serde_json::from_str(line).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed audit line: {e}"),
                )
            })?;
            tip = record.record_hash.clone();
            count += 1;
        }
        let tip = tip.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "empty audit chain has no tip to anchor",
            )
        })?;
        let anchor_body = fs::read_to_string(self.anchor_path()).map_err(|e| {
            io::Error::new(e.kind(), format!("chain anchor sidecar unreadable: {e}"))
        })?;
        let anchor: crate::audit::anchor::ChainAnchor = serde_json::from_str(&anchor_body)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed chain anchor: {e}"),
                )
            })?;
        crate::audit::anchor::verify_chain_anchor(&anchor, expected_public_key, &tip, count)
            .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))
    }

    fn append_inner(&self, record: &AuditRecord) -> io::Result<(String, u64)> {
        self.ready()?;
        let _guard = self.inner.lock.lock().expect("audit store lock poisoned");
        let process_guard = AppendLockGuard::acquire(&self.inner.path)?;
        let content = fs::read_to_string(&self.inner.path)?;
        let mut lines: Vec<String> = content
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty())
            .map(ToString::to_string)
            .collect();

        let prev_hash = if let Some(tail_line) = lines.last() {
            let tail_record: AuditRecord = serde_json::from_str(tail_line).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("audit store tail line is malformed JSON: {e}"),
                )
            })?;
            let record_hash = tail_record.record_hash.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "audit store tail record missing record_hash; chain continuity cannot be trusted",
                )
            })?;
            if !is_hex_lower_n(&record_hash, 64) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "audit store tail record_hash has invalid format; chain continuity cannot be trusted",
                ));
            }
            Some(record_hash)
        } else {
            None
        };

        let mut chained = record.clone();
        chained.prev_record_hash = prev_hash;
        chained.record_hash = Some(compute_record_hash(&chained));

        lines.push(serde_json::to_string(&chained).map_err(io::Error::other)?);
        if lines.len() > self.inner.max_records {
            let keep_from = lines.len() - self.inner.max_records;
            lines = lines.split_off(keep_from);
        }
        let mut output = lines.join("\n");
        if !output.is_empty() {
            output.push('\n');
        }
        let tip = chained.record_hash.clone().expect("record_hash set above");
        let count = lines.len() as u64;
        write_replace_durable(&self.inner.path, output.as_bytes())?;
        process_guard.release()?;
        Ok((tip, count))
    }

    pub fn verify_existing_artifact_preflight(&self) -> io::Result<()> {
        self.ready()?;
        let _guard = self.inner.lock.lock().expect("audit store lock poisoned");

        let lock_path = lock_path_for(&self.inner.path);
        if lock_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "audit preflight failed: lock file exists at {}; another writer may be active or a stale lock may remain after an incident",
                    lock_path.display()
                ),
            ));
        }

        let tmp_path = temp_path_for(&self.inner.path);
        if tmp_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "audit preflight failed: temp file exists at {}; treat as durability incident before serving traffic",
                    tmp_path.display()
                ),
            ));
        }

        let content = fs::read_to_string(&self.inner.path)?;
        let mut prev_record_hash: Option<String> = None;
        let mut non_empty_index: usize = 0;

        for (line_no, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }

            let record: AuditRecord = serde_json::from_str(line).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "audit preflight failed: malformed JSON at line {}: {e}",
                        line_no + 1
                    ),
                )
            })?;

            let stored_record_hash = record.record_hash.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "audit preflight failed: missing record_hash at line {}",
                        line_no + 1
                    ),
                )
            })?;
            if !is_hex_lower_n(&stored_record_hash, 64) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "audit preflight failed: invalid record_hash format at line {}",
                        line_no + 1
                    ),
                ));
            }

            let computed_record_hash = compute_record_hash(&record);
            if computed_record_hash != stored_record_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "audit preflight failed: record_hash mismatch at line {}",
                        line_no + 1
                    ),
                ));
            }

            if non_empty_index == 0 {
                if record.prev_record_hash.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "audit preflight failed: first record must have prev_record_hash=null (line {})",
                            line_no + 1
                        ),
                    ));
                }
            } else {
                let expected_prev = prev_record_hash.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "audit preflight failed: previous record_hash unavailable",
                    )
                })?;
                let actual_prev = record.prev_record_hash.as_deref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "audit preflight failed: missing prev_record_hash at line {}",
                            line_no + 1
                        ),
                    )
                })?;
                if actual_prev != expected_prev {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "audit preflight failed: prev_record_hash mismatch at line {}",
                            line_no + 1
                        ),
                    ));
                }
            }

            prev_record_hash = Some(stored_record_hash);
            non_empty_index += 1;
        }

        Ok(())
    }

    pub fn recent(&self, limit: usize) -> io::Result<Vec<AuditRecord>> {
        self.ready()?;
        let _guard = self.inner.lock.lock().expect("audit store lock poisoned");
        let content = fs::read_to_string(&self.inner.path).unwrap_or_default();
        let mut records = Vec::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(rec) = serde_json::from_str::<AuditRecord>(line) {
                records.push(rec);
            }
        }
        let keep = limit.min(records.len());
        Ok(records.into_iter().rev().take(keep).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FinalDecision;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_record(request_id: &str) -> AuditRecord {
        AuditRecord {
            request_id: request_id.to_string(),
            calc_version: Some("plca_v1".to_string()),
            profile_name: "br_default_v1".to_string(),
            profile_version: "2026.02".to_string(),
            timestamp_utc_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_millis() as u64,
            user_id: "u1".to_string(),
            amount_cents: 150_000,
            risk_bps: 1200,
            final_decision: FinalDecision::Approved,
            trace: serde_json::json!(["Approved"]),
            audit_hash: "abcd".repeat(16),
            hash_algo: "blake3".to_string(),
            sha3_shadow: None,
            prev_record_hash: None,
            record_hash: None,
        }
    }

    #[test]
    fn append_adds_chain_fields() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_chain_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let store = AuditStore::new(&path, 10);
        let r1 = sample_record("req-1");
        let r2 = sample_record("req-2");

        store.append(&r1).expect("append r1");
        store.append(&r2).expect("append r2");

        let recent = store.recent(10).expect("recent");
        assert_eq!(recent.len(), 2);
        let newest = &recent[0];
        let older = &recent[1];

        assert!(older.record_hash.is_some());
        assert_eq!(older.prev_record_hash, None);
        assert!(newest.record_hash.is_some());
        assert_eq!(newest.prev_record_hash, older.record_hash);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn audit_store_append_works_on_empty_file() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_empty_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let store = AuditStore::new(&path, 10);
        let r1 = sample_record("req-empty-1");

        store.append(&r1).expect("append to empty store");
        let recent = store.recent(10).expect("recent");
        assert_eq!(recent.len(), 1);
        assert!(recent[0].record_hash.is_some());
        assert_eq!(recent[0].prev_record_hash, None);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn audit_store_append_fails_on_malformed_tail_json() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_malformed_tail_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::write(&path, "this is not json\n").expect("write malformed tail");
        let store = AuditStore::new(&path, 10);
        let r1 = sample_record("req-should-fail");

        let err = store
            .append(&r1)
            .expect_err("append must fail on malformed tail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn audit_store_append_fails_on_tail_missing_record_hash() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_missing_record_hash_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let store = AuditStore::new(&path, 10);

        let mut tail = sample_record("legacy-tail-without-record-hash");
        tail.prev_record_hash = None;
        tail.record_hash = None;
        let tail_line = serde_json::to_string(&tail).expect("serialize tail record");
        fs::write(&path, format!("{tail_line}\n")).expect("write tail record");

        let r1 = sample_record("req-should-fail");
        let err = store
            .append(&r1)
            .expect_err("append must fail when tail has no usable record_hash");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn audit_store_append_success_removes_temp_file_and_lock_file() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_tmp_cleanup_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let tmp_path = path.with_extension("jsonl.tmp");
        let lock_path = lock_path_for(&path);
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(&lock_path);

        let store = AuditStore::new(&path, 10);
        let r1 = sample_record("req-temp-cleanup");
        store.append(&r1).expect("append");

        assert!(
            !tmp_path.exists(),
            "temporary replace file should not remain after successful append"
        );
        assert!(
            !lock_path.exists(),
            "append lock file should not remain after successful append"
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn audit_store_append_fails_when_lock_file_already_exists() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_lock_exists_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let store = AuditStore::new(&path, 10);
        fs::write(&lock_path, "locked").expect("create lock file");

        let err = store
            .append(&sample_record("req-locked"))
            .expect_err("append must fail when lock file exists");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(
            err.to_string()
                .contains("another writer may be active or a stale lock may remain"),
            "lock-file failure message should mention active writer or stale lock incident"
        );

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(lock_path);
    }

    #[test]
    fn audit_store_append_with_existing_lock_preserves_existing_file_content() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_lock_preserves_content_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let original = "existing content\n";
        fs::write(&path, original).expect("write original content");
        fs::write(&lock_path, "locked").expect("create lock file");
        let store = AuditStore::new(&path, 10);

        let err = store
            .append(&sample_record("req-locked-preserve"))
            .expect_err("append must fail when lock file exists");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let after = fs::read_to_string(&path).expect("read file after lock failure");
        assert_eq!(after, original);

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(lock_path);
    }

    #[test]
    fn audit_store_append_invalid_tail_preserves_existing_file_content() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preserve_invalid_tail_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let original = "this is not json\n";
        let _ = fs::remove_file(&lock_path);
        fs::write(&path, original).expect("write malformed tail");
        let store = AuditStore::new(&path, 10);

        let r1 = sample_record("req-preserve-on-failure");
        let err = store
            .append(&r1)
            .expect_err("append must fail on malformed tail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let after = fs::read_to_string(&path).expect("read file after failed append");
        assert_eq!(after, original);
        assert!(
            !lock_path.exists(),
            "append lock file should be released after append failure"
        );

        let _ = fs::remove_file(path);
    }

    #[test]
    fn preflight_allows_missing_file_by_initializing_empty_artifact() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_missing_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);

        let store = AuditStore::new(&path, 10);
        store
            .verify_existing_artifact_preflight()
            .expect("missing file should be treated as empty chain");
        assert!(path.exists(), "ready() should create missing audit file");

        let _ = fs::remove_file(path);
    }

    #[test]
    fn preflight_allows_empty_file() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_empty_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);
        fs::write(&path, "").expect("write empty file");

        let store = AuditStore::new(&path, 10);
        store
            .verify_existing_artifact_preflight()
            .expect("empty file should be a valid empty chain");

        let _ = fs::remove_file(path);
    }

    #[test]
    fn preflight_fails_on_malformed_json_line() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_malformed_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);
        fs::write(&path, "not json\n").expect("write malformed line");

        let store = AuditStore::new(&path, 10);
        let err = store
            .verify_existing_artifact_preflight()
            .expect_err("malformed line must fail preflight");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn preflight_fails_on_missing_or_invalid_record_hash() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_record_hash_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);

        let mut record = sample_record("preflight-missing-record-hash");
        record.record_hash = None;
        let line = serde_json::to_string(&record).expect("serialize record");
        fs::write(&path, format!("{line}\n")).expect("write line");
        let store = AuditStore::new(&path, 10);
        let err = store
            .verify_existing_artifact_preflight()
            .expect_err("missing record_hash must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        record.record_hash = Some("ABC123".to_string());
        let line = serde_json::to_string(&record).expect("serialize record invalid hash");
        fs::write(&path, format!("{line}\n")).expect("write invalid hash line");
        let err = store
            .verify_existing_artifact_preflight()
            .expect_err("invalid record_hash format must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn preflight_fails_on_record_hash_mismatch() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_hash_mismatch_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);

        let mut record = sample_record("preflight-hash-mismatch");
        record.record_hash = Some("0".repeat(64));
        let line = serde_json::to_string(&record).expect("serialize record");
        fs::write(&path, format!("{line}\n")).expect("write mismatched hash line");

        let store = AuditStore::new(&path, 10);
        let err = store
            .verify_existing_artifact_preflight()
            .expect_err("mismatched record_hash must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn preflight_fails_on_prev_record_hash_mismatch() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_prev_mismatch_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);
        let store = AuditStore::new(&path, 10);

        let r1 = sample_record("preflight-prev-1");
        let r2 = sample_record("preflight-prev-2");
        store.append(&r1).expect("append r1");
        store.append(&r2).expect("append r2");

        let content = fs::read_to_string(&path).expect("read chain");
        let mut lines: Vec<String> = content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToString::to_string)
            .collect();
        let mut second: AuditRecord = serde_json::from_str(&lines[1]).expect("parse second record");
        second.prev_record_hash = Some("f".repeat(64));
        lines[1] = serde_json::to_string(&second).expect("serialize tampered second");
        fs::write(&path, format!("{}\n{}\n", lines[0], lines[1])).expect("write tampered chain");

        let err = store
            .verify_existing_artifact_preflight()
            .expect_err("prev_record_hash mismatch must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn preflight_fails_when_lock_file_exists() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_lock_exists_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);
        fs::write(&path, "").expect("create empty audit file");
        fs::write(&lock_path, "locked").expect("create lock file");

        let store = AuditStore::new(&path, 10);
        let err = store
            .verify_existing_artifact_preflight()
            .expect_err("existing lock must fail preflight");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(lock_path);
    }

    #[test]
    fn preflight_fails_when_temp_file_exists() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_preflight_tmp_exists_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let lock_path = lock_path_for(&path);
        let tmp_path = temp_path_for(&path);
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&tmp_path);
        fs::write(&path, "").expect("create empty audit file");
        fs::write(&tmp_path, "tmp").expect("create temp file");

        let store = AuditStore::new(&path, 10);
        let err = store
            .verify_existing_artifact_preflight()
            .expect_err("existing temp file must fail preflight");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(tmp_path);
    }

    #[test]
    fn signed_anchor_verifies_and_rejects_rewritten_chain() {
        let path = std::env::temp_dir().join(format!(
            "nexo_audit_anchor_{}.jsonl",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let store = AuditStore::new(&path, 10);
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        store
            .append_signed(&sample_record("req-1"), &key)
            .expect("append 1");
        store
            .append_signed(&sample_record("req-2"), &key)
            .expect("append 2");
        store
            .verify_anchor(&key.verifying_key())
            .expect("anchor verifies");
        // Wrong expected key fails closed.
        let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        assert!(store.verify_anchor(&other.verifying_key()).is_err());
        // Unsigned append moves the tip; stale anchor must be rejected.
        store.append(&sample_record("req-3")).expect("append 3");
        assert!(store.verify_anchor(&key.verifying_key()).is_err());
        let _ = fs::remove_file(store.anchor_path());
        let _ = fs::remove_file(path);
    }
}
