//! SQLite storage layer compatible with existing `/var/lib/netusage/usage.db`
//! plus an automatic `traffic_domain_totals` rollup table for <2ms All-time queries.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{Datelike, Duration as ChronoDuration, Local, NaiveDate, TimeZone, Timelike};
use rusqlite::{params, params_from_iter, Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use crate::pools::{
    classify_domain, compute_counter_delta, compute_cycle_window, infer_service_name,
    local_midnight, normalize_domain, DomainRule, UsagePool, BUILTIN_DOMAIN_RULES, DEFAULT_POOL,
};
use crate::service::LiveDomainStats;

pub const SYSTEM_DB_PATH: &str = "/var/lib/netusage/usage.db";
pub const SYSTEM_STATS_PATH: &str = "/run/netusage/netusage.stats.json";

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{}/{}", home.trim_end_matches('/'), rest);
        }
    } else if path == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return home;
        }
    }
    path.to_string()
}

fn path_is_writable(path: &Path) -> bool {
    let cstr = match std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        Ok(s) => s,
        Err(_) => return false,
    };
    unsafe { libc::access(cstr.as_ptr(), libc::W_OK) == 0 }
}

fn path_is_readable(path: &Path) -> bool {
    let cstr = match std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        Ok(s) => s,
        Err(_) => return false,
    };
    unsafe { libc::access(cstr.as_ptr(), libc::R_OK) == 0 }
}

pub fn resolve_db_path(explicit: Option<&str>) -> String {
    if let Some(p) = explicit {
        if !p.is_empty() {
            return expand_tilde(p);
        }
    }
    if let Ok(env_p) = std::env::var("NETUSAGE_DB") {
        if !env_p.is_empty() {
            return expand_tilde(&env_p);
        }
    }
    let euid = unsafe { libc::geteuid() };
    let sys_dir = Path::new("/var/lib/netusage");
    if euid == 0 || (sys_dir.is_dir() && path_is_writable(sys_dir)) {
        return SYSTEM_DB_PATH.to_string();
    }
    let sys_db = Path::new(SYSTEM_DB_PATH);
    if sys_db.exists() && path_is_readable(sys_db) {
        return SYSTEM_DB_PATH.to_string();
    }
    expand_tilde("~/.local/share/netusage/usage.db")
}

pub fn resolve_stats_path(explicit: Option<&str>) -> String {
    if let Some(p) = explicit {
        if !p.is_empty() {
            return expand_tilde(p);
        }
    }
    if let Ok(env_p) = std::env::var("NETUSAGE_STATS") {
        if !env_p.is_empty() {
            return expand_tilde(&env_p);
        }
    }
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return SYSTEM_STATS_PATH.to_string();
    }
    let sys_stats = Path::new(SYSTEM_STATS_PATH);
    if sys_stats.exists() && path_is_readable(sys_stats) {
        return SYSTEM_STATS_PATH.to_string();
    }
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        if Path::new(&rt).is_dir() {
            return format!("{}/netusage.stats.json", rt.trim_end_matches('/'));
        }
    }
    expand_tilde("~/.local/share/netusage/netusage.stats.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedDomain {
    pub domain: String,
    pub label: String,
    pub promo_bucket: String,
    pub alert_bytes: u64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedStat {
    pub domain: String,
    pub label: String,
    pub bucket: String,
    pub apps: String,
    pub today_bytes: u64,
    pub cycle_bytes: u64,
    pub live_rx_bps: f64,
    pub live_tx_bps: f64,
    pub alert_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeenSsid {
    pub ssid: String,
    pub iface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub last_ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeenDomain {
    pub domain: String,
    pub service: String,
    pub pool: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainEntry {
    pub domain: String,
    pub service: String,
    pub bucket: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub service: String,
    pub bucket: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub domains: Vec<DomainEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub app: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub services: Vec<ServiceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolDomainBreakdown {
    pub domain: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolServiceBreakdown {
    pub service: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub domains: Vec<PoolDomainBreakdown>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolSummary {
    pub pool: UsagePool,
    pub name: String,
    pub ssid: String,
    pub enabled: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub offset_bytes: u64,
    pub effective_used: u64,
    pub quota_bytes: u64,
    pub has_cap: bool,
    pub cap_pct: f64,
    pub remaining_bytes: u64,
    pub share_pct: f64,
    pub services: Vec<PoolServiceBreakdown>,
    pub site_count: usize,
    pub domain_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolRuleView {
    pub pattern: String,
    pub service: String,
    pub bucket: String,
    pub priority: i32,
    pub custom: bool,
}

#[derive(Debug, Clone)]
pub struct CapAlertSummary {
    pub pool: UsagePool,
    pub effective_used: u64,
    pub remaining_bytes: u64,
    pub cap_pct: f64,
    pub cycle_key: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportRecord {
    pub ssid: String,
    pub iface: String,
    pub app: String,
    pub service: String,
    pub promo_bucket: String,
    pub domain: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct UsageStore {
    pub db_path: String,
}

impl UsageStore {
    pub fn new(explicit_path: Option<&str>) -> Result<Self, String> {
        let db_path = resolve_db_path(explicit_path);
        if let Some(parent) = PathBuf::from(&db_path).parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let store = Self { db_path };
        store.init_db()?;
        Ok(store)
    }

    pub fn can_write(&self) -> bool {
        let p = Path::new(&self.db_path);
        if p.exists() {
            path_is_writable(p)
        } else if let Some(parent) = p.parent() {
            path_is_writable(parent)
        } else {
            false
        }
    }

    fn connect(&self, readonly: bool) -> Result<Connection, String> {
        let p = Path::new(&self.db_path);
        let conn = if readonly && p.exists() {
            Connection::open_with_flags(
                p,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        } else {
            Connection::open_with_flags(
                p,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        }
        .map_err(|e| format!("SQLite open failed ({}): {e}", self.db_path))?;

        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| format!("SQLite busy_timeout failed: {e}"))?;
        if !readonly {
            let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        }
        Ok(conn)
    }

    fn has_rollup_table(conn: &Connection) -> bool {
        conn.query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='traffic_domain_totals'",
            [],
            |_| Ok(()),
        )
        .is_ok()
    }

    fn init_db(&self) -> Result<(), String> {
        let p = Path::new(&self.db_path);
        if p.exists() && !path_is_writable(p) {
            return Ok(());
        }
        let conn = self.connect(false)?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS traffic_minute (
                bucket_ts INTEGER NOT NULL,
                ssid TEXT NOT NULL,
                iface TEXT NOT NULL,
                app TEXT NOT NULL,
                service TEXT NOT NULL,
                domain TEXT NOT NULL,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_ts, ssid, iface, app, service, domain)
            );
            CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic_minute(bucket_ts);
            CREATE INDEX IF NOT EXISTS idx_traffic_domain ON traffic_minute(domain);
            CREATE INDEX IF NOT EXISTS idx_traffic_app ON traffic_minute(app);

            CREATE TABLE IF NOT EXISTS traffic_domain_totals (
                ssid TEXT NOT NULL,
                domain TEXT NOT NULL,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                last_ts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (ssid, domain)
            );
            CREATE INDEX IF NOT EXISTS idx_domain_totals_domain ON traffic_domain_totals(domain);

            CREATE TRIGGER IF NOT EXISTS trg_traffic_minute_ai AFTER INSERT ON traffic_minute
            BEGIN
                INSERT INTO traffic_domain_totals (ssid, domain, rx_bytes, tx_bytes, last_ts)
                VALUES (NEW.ssid, NEW.domain, NEW.rx_bytes, NEW.tx_bytes, NEW.bucket_ts)
                ON CONFLICT(ssid, domain) DO UPDATE SET
                    rx_bytes = traffic_domain_totals.rx_bytes + excluded.rx_bytes,
                    tx_bytes = traffic_domain_totals.tx_bytes + excluded.tx_bytes,
                    last_ts = MAX(traffic_domain_totals.last_ts, excluded.last_ts);
            END;

            CREATE TRIGGER IF NOT EXISTS trg_traffic_minute_au AFTER UPDATE OF rx_bytes, tx_bytes ON traffic_minute
            BEGIN
                INSERT INTO traffic_domain_totals (ssid, domain, rx_bytes, tx_bytes, last_ts)
                VALUES (NEW.ssid, NEW.domain, NEW.rx_bytes - OLD.rx_bytes, NEW.tx_bytes - OLD.tx_bytes, NEW.bucket_ts)
                ON CONFLICT(ssid, domain) DO UPDATE SET
                    rx_bytes = traffic_domain_totals.rx_bytes + excluded.rx_bytes,
                    tx_bytes = traffic_domain_totals.tx_bytes + excluded.tx_bytes,
                    last_ts = MAX(traffic_domain_totals.last_ts, excluded.last_ts);
            END;

            CREATE TABLE IF NOT EXISTS interface_state (
                iface TEXT PRIMARY KEY,
                last_rx INTEGER NOT NULL,
                last_tx INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pinned_domains (
                domain TEXT PRIMARY KEY,
                label TEXT NOT NULL DEFAULT '',
                promo_bucket TEXT NOT NULL DEFAULT '',
                alert_bytes INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS promo_buckets (
                name TEXT PRIMARY KEY,
                ssid TEXT NOT NULL DEFAULT '*',
                quota_bytes INTEGER NOT NULL DEFAULT 0,
                offset_bytes INTEGER NOT NULL DEFAULT 0,
                reset_mode TEXT NOT NULL DEFAULT 'monthly',
                reset_day INTEGER NOT NULL DEFAULT 1,
                promo_days INTEGER NOT NULL DEFAULT 7,
                start_ts INTEGER NOT NULL DEFAULT 0,
                alert_pcts TEXT NOT NULL DEFAULT '75,90,100',
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS domain_rules (
                pattern TEXT PRIMARY KEY,
                service_name TEXT NOT NULL,
                promo_bucket TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 5
            );

            CREATE TABLE IF NOT EXISTS alert_log (
                bucket_key TEXT NOT NULL,
                cycle_key TEXT NOT NULL,
                threshold_pct INTEGER NOT NULL,
                sent_at INTEGER NOT NULL,
                PRIMARY KEY (bucket_key, cycle_key, threshold_pct)
            );
            ",
        )
        .map_err(|e| format!("DB schema init failed: {e}"))?;

        // One-time backfill of `traffic_domain_totals` if upgrading an existing DB
        let rollup_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM traffic_domain_totals", [], |r| r.get(0))
            .unwrap_or(0);
        if rollup_count == 0 {
            let minute_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM traffic_minute", [], |r| r.get(0))
                .unwrap_or(0);
            if minute_count > 0 {
                let _ = conn.execute(
                    "INSERT OR REPLACE INTO traffic_domain_totals (ssid, domain, rx_bytes, tx_bytes, last_ts)
                     SELECT ssid, domain, COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0), COALESCE(MAX(bucket_ts), 0)
                     FROM traffic_minute
                     GROUP BY ssid, domain",
                    [],
                );
            }
        }

        // Seed capless default pools on fresh DB
        let pool_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM promo_buckets", [], |r| r.get(0))
            .unwrap_or(0);
        if pool_count == 0 {
            let ts = now_unix();
            for name in [DEFAULT_POOL, "GoWATCH", "GoSHARE", "GoPLAY"] {
                let _ = conn.execute(
                    "INSERT INTO promo_buckets
                     (name, ssid, quota_bytes, offset_bytes, reset_mode, reset_day, promo_days, start_ts, alert_pcts, enabled)
                     VALUES (?1, '*', 0, 0, 'monthly', 1, 30, ?2, '75,90,100', 1)",
                    params![name, ts],
                );
            }
        }
        Ok(())
    }

    // --- Interface monotonic counters ---

    pub fn update_interface_counter(
        &self,
        iface: &str,
        curr_rx: u64,
        curr_tx: u64,
        now_ts: Option<i64>,
    ) -> Result<(u64, u64), String> {
        let ts = now_ts.unwrap_or_else(now_unix);
        let conn = self.connect(false)?;
        let prev: Option<(i64, i64)> = conn
            .query_row(
                "SELECT last_rx, last_tx FROM interface_state WHERE iface = ?1",
                params![iface],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let dx_rx = compute_counter_delta(prev.map(|p| p.0.max(0) as u64), curr_rx);
        let dx_tx = compute_counter_delta(prev.map(|p| p.1.max(0) as u64), curr_tx);
        conn.execute(
            "INSERT INTO interface_state (iface, last_rx, last_tx, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(iface) DO UPDATE SET
                 last_rx = excluded.last_rx,
                 last_tx = excluded.last_tx,
                 updated_at = excluded.updated_at",
            params![iface, curr_rx as i64, curr_tx as i64, ts],
        )
        .map_err(|e| format!("update_interface_counter failed: {e}"))?;
        Ok((dx_rx, dx_tx))
    }

    // --- Custom domain rules & usage pools ---

    pub fn list_domain_rules(&self) -> Result<Vec<DomainRule>, String> {
        let conn = self.connect(true)?;
        let mut stmt = conn
            .prepare(
                "SELECT pattern, service_name, promo_bucket, priority
                 FROM domain_rules
                 ORDER BY priority ASC, LENGTH(pattern) DESC",
            )
            .map_err(|e| format!("list_domain_rules prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DomainRule {
                    pattern: r.get(0)?,
                    service: r.get(1)?,
                    bucket: r.get(2)?,
                    priority: r.get(3)?,
                })
            })
            .map_err(|e| format!("list_domain_rules query: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("list_domain_rules row: {e}"))?);
        }
        Ok(out)
    }

    pub fn set_domain_rule(
        &self,
        pattern: &str,
        service_name: &str,
        pool_name: &str,
        priority: i32,
    ) -> Result<(), String> {
        let pat = normalize_domain(pattern);
        if pat.is_empty() {
            return Err("Domain pattern cannot be empty".to_string());
        }
        let svc = if service_name.trim().is_empty() {
            pat.clone()
        } else {
            service_name.trim().to_string()
        };
        let pool = if pool_name.trim().is_empty() {
            DEFAULT_POOL.to_string()
        } else {
            pool_name.trim().to_string()
        };
        let conn = self.connect(false)?;
        conn.execute(
            "INSERT INTO domain_rules (pattern, service_name, promo_bucket, priority)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(pattern) DO UPDATE SET
                 service_name = excluded.service_name,
                 promo_bucket = excluded.promo_bucket,
                 priority = excluded.priority",
            params![pat, svc, pool, priority],
        )
        .map_err(|e| format!("set_domain_rule failed: {e}"))?;
        Ok(())
    }

    pub fn remove_domain_rule(&self, pattern: &str) -> Result<bool, String> {
        let pat = normalize_domain(pattern);
        let conn = self.connect(false)?;
        let changed = conn
            .execute("DELETE FROM domain_rules WHERE pattern = ?1", params![pat])
            .map_err(|e| format!("remove_domain_rule failed: {e}"))?;
        Ok(changed > 0)
    }

    pub fn list_pools(&self, include_disabled: bool) -> Result<Vec<UsagePool>, String> {
        let conn = self.connect(true)?;
        let sql = if include_disabled {
            "SELECT name, ssid, quota_bytes, offset_bytes, reset_mode, reset_day, promo_days, start_ts, alert_pcts, enabled
             FROM promo_buckets
             ORDER BY CASE WHEN name = 'All-Access' THEN 0 ELSE 1 END, name ASC"
        } else {
            "SELECT name, ssid, quota_bytes, offset_bytes, reset_mode, reset_day, promo_days, start_ts, alert_pcts, enabled
             FROM promo_buckets
             WHERE enabled = 1
             ORDER BY CASE WHEN name = 'All-Access' THEN 0 ELSE 1 END, name ASC"
        };
        let mut stmt = conn.prepare(sql).map_err(|e| format!("list_pools prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let pcts_raw: String = r.get(8)?;
                let mut pcts: Vec<i32> = pcts_raw
                    .split(',')
                    .filter_map(|p| p.trim().parse::<i32>().ok())
                    .collect();
                if pcts.is_empty() {
                    pcts = vec![75, 90, 100];
                }
                let q: i64 = r.get(2)?;
                let off: i64 = r.get(3)?;
                let en: i64 = r.get(9)?;
                Ok(UsagePool {
                    name: r.get(0)?,
                    ssid: r.get(1)?,
                    quota_bytes: q.max(0) as u64,
                    offset_bytes: off.max(0) as u64,
                    reset_mode: r.get(4)?,
                    reset_day: r.get(5)?,
                    promo_days: r.get(6)?,
                    start_ts: r.get(7)?,
                    alert_pcts: pcts,
                    enabled: en != 0,
                })
            })
            .map_err(|e| format!("list_pools query: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("list_pools row: {e}"))?);
        }
        Ok(out)
    }

    pub fn upsert_pool(&self, pool: &UsagePool) -> Result<(), String> {
        let name = pool.name.trim();
        if name.is_empty() {
            return Err("Pool name cannot be empty".to_string());
        }
        let ssid = if pool.ssid.trim().is_empty() { "*" } else { pool.ssid.trim() };
        let pcts_str = if pool.alert_pcts.is_empty() {
            "75,90,100".to_string()
        } else {
            pool.alert_pcts
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let start_ts = if pool.start_ts > 0 { pool.start_ts } else { now_unix() };
        let conn = self.connect(false)?;
        conn.execute(
            "INSERT INTO promo_buckets
             (name, ssid, quota_bytes, offset_bytes, reset_mode, reset_day, promo_days, start_ts, alert_pcts, enabled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(name) DO UPDATE SET
                 ssid = excluded.ssid,
                 quota_bytes = excluded.quota_bytes,
                 offset_bytes = excluded.offset_bytes,
                 reset_mode = excluded.reset_mode,
                 reset_day = excluded.reset_day,
                 promo_days = excluded.promo_days,
                 start_ts = excluded.start_ts,
                 alert_pcts = excluded.alert_pcts,
                 enabled = excluded.enabled",
            params![
                name,
                ssid,
                pool.quota_bytes as i64,
                pool.offset_bytes as i64,
                pool.reset_mode,
                pool.reset_day,
                pool.promo_days.max(1),
                start_ts,
                pcts_str,
                if pool.enabled { 1 } else { 0 }
            ],
        )
        .map_err(|e| format!("upsert_pool failed: {e}"))?;
        Ok(())
    }

    pub fn delete_pool(&self, name: &str) -> Result<bool, String> {
        let bname = name.trim();
        if bname.is_empty() || bname.eq_ignore_ascii_case(DEFAULT_POOL) {
            return Ok(false);
        }
        let conn = self.connect(false)?;
        let changed = conn
            .execute("DELETE FROM promo_buckets WHERE name = ?1", params![bname])
            .map_err(|e| format!("delete_pool failed: {e}"))?;
        if changed > 0 {
            let _ = conn.execute(
                "DELETE FROM domain_rules WHERE promo_bucket = ?1",
                params![bname],
            );
            return Ok(true);
        }
        Ok(false)
    }

    pub fn create_or_update_custom_pool(
        &self,
        name: &str,
        ssid: &str,
        patterns: &[String],
        quota_bytes: Option<u64>,
        enabled: bool,
    ) -> Result<UsagePool, String> {
        let pool_name = name.trim();
        if pool_name.is_empty() {
            return Err("Pool name cannot be empty".to_string());
        }
        let existing = self
            .list_pools(true)?
            .into_iter()
            .find(|b| b.name.eq_ignore_ascii_case(pool_name));
        let canonical_name = existing
            .as_ref()
            .map(|b| b.name.clone())
            .unwrap_or_else(|| pool_name.to_string());
        let ssid_clean = if ssid.trim().is_empty() {
            "*".to_string()
        } else {
            ssid.trim().to_string()
        };
        let pool = match existing {
            Some(mut ex) => {
                ex.ssid = ssid_clean;
                if let Some(q) = quota_bytes {
                    ex.quota_bytes = q;
                }
                ex.enabled = enabled;
                ex
            }
            None => {
                let mut p = UsagePool::new_capless(&canonical_name, ssid_clean, now_unix());
                p.quota_bytes = quota_bytes.unwrap_or(0);
                p.enabled = enabled;
                p
            }
        };
        self.upsert_pool(&pool)?;

        let existing_rules = self.list_domain_rules()?;
        for raw_pat in patterns {
            let pat = normalize_domain(raw_pat);
            if pat.is_empty() {
                continue;
            }
            let sample_dom = pat
                .strip_prefix("*.")
                .unwrap_or_else(|| pat.trim_start_matches(['*', '.']));
            let (mut svc, _) = classify_domain(sample_dom, &existing_rules);
            if svc.is_empty() || svc == "Uncategorized" {
                let inferred = infer_service_name(sample_dom);
                svc = if inferred.is_empty() { pat.clone() } else { inferred };
            }
            self.set_domain_rule(&pat, &svc, &canonical_name, 2)?;
        }
        Ok(pool)
    }

    pub fn list_pool_rules(&self, pool_name: &str, include_builtin: bool) -> Result<Vec<PoolRuleView>, String> {
        let custom = self.list_domain_rules()?;
        Ok(Self::build_pool_rules_from_slice(pool_name, &custom, include_builtin))
    }

    pub fn build_pool_rules_from_slice(
        pool_name: &str,
        custom: &[DomainRule],
        include_builtin: bool,
    ) -> Vec<PoolRuleView> {
        let target = pool_name.trim().to_ascii_lowercase();
        let custom_pats: HashSet<String> = custom.iter().map(|r| r.pattern.to_ascii_lowercase()).collect();
        let mut out = Vec::new();
        for r in custom {
            if r.bucket.to_ascii_lowercase() == target {
                out.push(PoolRuleView {
                    pattern: r.pattern.clone(),
                    service: r.service.clone(),
                    bucket: r.bucket.clone(),
                    priority: r.priority,
                    custom: true,
                });
            }
        }
        if include_builtin {
            for &(pat, svc, bucket, prio) in BUILTIN_DOMAIN_RULES {
                if bucket.to_ascii_lowercase() == target && !custom_pats.contains(&pat.to_ascii_lowercase()) {
                    out.push(PoolRuleView {
                        pattern: pat.to_string(),
                        service: svc.to_string(),
                        bucket: bucket.to_string(),
                        priority: prio,
                        custom: false,
                    });
                }
            }
        }
        out
    }

    // --- Pinned domains ---

    pub fn pin_domain(
        &self,
        domain: &str,
        label: &str,
        pool_name: &str,
        alert_bytes: u64,
    ) -> Result<(), String> {
        let dom = normalize_domain(domain);
        if dom.is_empty() {
            return Err("Domain cannot be empty".to_string());
        }
        let ts = now_unix();
        let conn = self.connect(false)?;
        conn.execute(
            "INSERT INTO pinned_domains (domain, label, promo_bucket, alert_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(domain) DO UPDATE SET
                 label = CASE WHEN excluded.label != '' THEN excluded.label ELSE pinned_domains.label END,
                 promo_bucket = CASE WHEN excluded.promo_bucket != '' THEN excluded.promo_bucket ELSE pinned_domains.promo_bucket END,
                 alert_bytes = CASE WHEN excluded.alert_bytes > 0 THEN excluded.alert_bytes ELSE pinned_domains.alert_bytes END",
            params![dom, label.trim(), pool_name.trim(), alert_bytes as i64, ts],
        )
        .map_err(|e| format!("pin_domain failed: {e}"))?;
        drop(conn);

        if !pool_name.trim().is_empty() {
            let rules = self.list_domain_rules()?;
            let (svc, _) = classify_domain(&dom, &rules);
            let lbl = if label.trim().is_empty() { &svc } else { label.trim() };
            self.set_domain_rule(&dom, lbl, pool_name.trim(), 1)?;
        }
        Ok(())
    }

    pub fn unpin_domain(&self, domain: &str) -> Result<bool, String> {
        let dom = normalize_domain(domain);
        let conn = self.connect(false)?;
        let changed = conn
            .execute("DELETE FROM pinned_domains WHERE domain = ?1", params![dom])
            .map_err(|e| format!("unpin_domain failed: {e}"))?;
        Ok(changed > 0)
    }

    pub fn is_pinned(&self, domain: &str) -> Result<bool, String> {
        let dom = normalize_domain(domain);
        let conn = self.connect(true)?;
        let found: Result<i64, _> = conn.query_row(
            "SELECT 1 FROM pinned_domains WHERE domain = ?1",
            params![dom],
            |r| r.get(0),
        );
        Ok(found.is_ok())
    }

    pub fn list_pinned_domains(&self) -> Result<Vec<PinnedDomain>, String> {
        let conn = self.connect(true)?;
        let mut stmt = conn
            .prepare(
                "SELECT domain, label, promo_bucket, alert_bytes, created_at
                 FROM pinned_domains
                 ORDER BY created_at ASC, domain ASC",
            )
            .map_err(|e| format!("list_pinned_domains prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let ab: i64 = r.get(3)?;
                Ok(PinnedDomain {
                    domain: r.get(0)?,
                    label: r.get(1)?,
                    promo_bucket: r.get(2)?,
                    alert_bytes: ab.max(0) as u64,
                    created_at: r.get(4)?,
                })
            })
            .map_err(|e| format!("list_pinned_domains query: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("list_pinned_domains row: {e}"))?);
        }
        Ok(out)
    }

    // --- Recording traffic ---

    pub fn record_traffic(
        &self,
        ts: i64,
        ssid: &str,
        iface: &str,
        records: &[(String, String, u64, u64)],
    ) -> Result<(), String> {
        let bucket_ts = (ts / 60) * 60;
        let rules = self.list_domain_rules()?;
        let ssid_clean = if ssid.trim().is_empty() { "disconnected" } else { ssid.trim() };
        let iface_clean = if iface.trim().is_empty() { "unknown" } else { iface.trim() };

        let mut agg: HashMap<(String, String, String), (u64, u64)> = HashMap::new();
        let mut class_cache: HashMap<String, String> = HashMap::new();
        for (app, domain, rx, tx) in records {
            if *rx == 0 && *tx == 0 {
                continue;
            }
            let app_clean = if app.trim().is_empty() {
                "system".to_string()
            } else {
                app.trim().to_string()
            };
            let dom_norm = normalize_domain(domain);
            let dom_clean = if dom_norm.is_empty() {
                "uncategorized".to_string()
            } else {
                dom_norm
            };
            let svc_name = class_cache
                .entry(dom_clean.clone())
                .or_insert_with(|| classify_domain(&dom_clean, &rules).0)
                .clone();
            let entry = agg.entry((app_clean, svc_name, dom_clean)).or_insert((0, 0));
            entry.0 += *rx;
            entry.1 += *tx;
        }
        if agg.is_empty() {
            return Ok(());
        }

        let mut conn = self.connect(false)?;
        let tx_db = conn.transaction().map_err(|e| format!("record_traffic tx: {e}"))?;
        {
            let mut stmt = tx_db
                .prepare_cached(
                    "INSERT INTO traffic_minute (bucket_ts, ssid, iface, app, service, domain, rx_bytes, tx_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(bucket_ts, ssid, iface, app, service, domain) DO UPDATE SET
                         rx_bytes = traffic_minute.rx_bytes + excluded.rx_bytes,
                         tx_bytes = traffic_minute.tx_bytes + excluded.tx_bytes",
                )
                .map_err(|e| format!("record_traffic prepare: {e}"))?;
            for ((app, svc, dom), (rx, tx)) in agg {
                stmt.execute(params![
                    bucket_ts,
                    ssid_clean,
                    iface_clean,
                    app,
                    svc,
                    dom,
                    rx as i64,
                    tx as i64
                ])
                .map_err(|e| format!("record_traffic exec: {e}"))?;
            }
        }
        tx_db.commit().map_err(|e| format!("record_traffic commit: {e}"))?;
        Ok(())
    }

    // --- Summaries, tree, pinned stats, history, export ---

    pub fn get_totals(
        &self,
        start_ts: i64,
        end_ts: Option<i64>,
        ssid: Option<&str>,
    ) -> Result<(u64, u64), String> {
        let conn = self.connect(true)?;
        // Fast path: all-time totals from rollup table
        if start_ts <= 0 && end_ts.is_none() && Self::has_rollup_table(&conn) {
            let (rx, tx): (i64, i64) = if let Some(s) = ssid.filter(|s| !s.is_empty() && *s != "*") {
                conn.query_row(
                    "SELECT COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0)
                     FROM traffic_domain_totals WHERE ssid = ?1",
                    params![s],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| format!("get_totals rollup: {e}"))?
            } else {
                conn.query_row(
                    "SELECT COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0)
                     FROM traffic_domain_totals",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| format!("get_totals rollup: {e}"))?
            };
            return Ok((rx.max(0) as u64, tx.max(0) as u64));
        }

        let end_val = end_ts.unwrap_or_else(|| now_unix() + 60);
        let (rx, tx): (i64, i64) = if let Some(s) = ssid.filter(|s| !s.is_empty() && *s != "*") {
            conn.query_row(
                "SELECT COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0)
                 FROM traffic_minute
                 WHERE bucket_ts >= ?1 AND bucket_ts < ?2 AND ssid = ?3",
                params![start_ts, end_val, s],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("get_totals: {e}"))?
        } else {
            conn.query_row(
                "SELECT COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0)
                 FROM traffic_minute
                 WHERE bucket_ts >= ?1 AND bucket_ts < ?2",
                params![start_ts, end_val],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("get_totals: {e}"))?
        };
        Ok((rx.max(0) as u64, tx.max(0) as u64))
    }

    pub fn list_seen_ssids(&self) -> Result<Vec<SeenSsid>, String> {
        let conn = self.connect(true)?;
        if Self::has_rollup_table(&conn) {
            let mut stmt = conn
                .prepare(
                    "SELECT ssid, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx, MAX(last_ts) AS last_ts
                     FROM traffic_domain_totals
                     GROUP BY ssid
                     ORDER BY (rx + tx) DESC",
                )
                .map_err(|e| format!("list_seen_ssids rollup prepare: {e}"))?;
            let rows = stmt
                .query_map([], |r| {
                    let rx = r.get::<_, i64>(1)?.max(0) as u64;
                    let tx = r.get::<_, i64>(2)?.max(0) as u64;
                    Ok(SeenSsid {
                        ssid: r.get(0)?,
                        iface: String::new(),
                        rx_bytes: rx,
                        tx_bytes: tx,
                        total_bytes: rx + tx,
                        last_ts: r.get(3)?,
                    })
                })
                .map_err(|e| format!("list_seen_ssids rollup query: {e}"))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| format!("list_seen_ssids row: {e}"))?);
            }
            return Ok(out);
        }

        let mut stmt = conn
            .prepare(
                "SELECT ssid, iface, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx, MAX(bucket_ts) AS last_ts
                 FROM traffic_minute
                 GROUP BY ssid, iface
                 ORDER BY (rx + tx) DESC",
            )
            .map_err(|e| format!("list_seen_ssids prepare: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let rx = r.get::<_, i64>(2)?.max(0) as u64;
                let tx = r.get::<_, i64>(3)?.max(0) as u64;
                Ok(SeenSsid {
                    ssid: r.get(0)?,
                    iface: r.get(1)?,
                    rx_bytes: rx,
                    tx_bytes: tx,
                    total_bytes: rx + tx,
                    last_ts: r.get(4)?,
                })
            })
            .map_err(|e| format!("list_seen_ssids query: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("list_seen_ssids row: {e}"))?);
        }
        Ok(out)
    }

    pub fn list_seen_services_and_domains(&self, limit: usize) -> Result<Vec<SeenDomain>, String> {
        let rules = self.list_domain_rules()?;
        let conn = self.connect(true)?;
        let sql = if Self::has_rollup_table(&conn) {
            "SELECT domain, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
             FROM traffic_domain_totals
             WHERE domain != 'uncategorized' AND domain != ''
             GROUP BY domain
             ORDER BY (rx + tx) DESC
             LIMIT ?1"
        } else {
            "SELECT domain, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
             FROM traffic_minute
             WHERE domain != 'uncategorized' AND domain != ''
             GROUP BY domain
             ORDER BY (rx + tx) DESC
             LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| format!("list_seen_domains prepare: {e}"))?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
                let dom: String = r.get(0)?;
                let rx = r.get::<_, i64>(1)?.max(0) as u64;
                let tx = r.get::<_, i64>(2)?.max(0) as u64;
                Ok((dom, rx, tx))
            })
            .map_err(|e| format!("list_seen_domains query: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            let (dom, rx, tx) = row.map_err(|e| format!("list_seen_domains row: {e}"))?;
            let (svc, pool) = classify_domain(&dom, &rules);
            out.push(SeenDomain {
                domain: dom,
                service: svc,
                pool,
                rx_bytes: rx,
                tx_bytes: tx,
                total_bytes: rx + tx,
            });
        }
        Ok(out)
    }

    pub fn get_tree_data(
        &self,
        start_ts: i64,
        end_ts: Option<i64>,
        ssid: Option<&str>,
    ) -> Result<Vec<AppEntry>, String> {
        let end_val = end_ts.unwrap_or_else(|| now_unix() + 60);
        let rules = self.list_domain_rules()?;
        let pinned_set: HashSet<String> = self
            .list_pinned_domains()?
            .into_iter()
            .map(|p| p.domain)
            .collect();

        let conn = self.connect(true)?;
        let rows_vec: Vec<(String, String, u64, u64)> =
            if let Some(s) = ssid.filter(|s| !s.is_empty() && *s != "*") {
                let mut stmt = conn
                    .prepare(
                        "SELECT app, domain, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
                         FROM traffic_minute
                         WHERE bucket_ts >= ?1 AND bucket_ts < ?2 AND ssid = ?3
                         GROUP BY app, domain",
                    )
                    .map_err(|e| format!("get_tree_data prepare: {e}"))?;
                let collected = stmt
                    .query_map(params![start_ts, end_val, s], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get::<_, i64>(2)?.max(0) as u64,
                            r.get::<_, i64>(3)?.max(0) as u64,
                        ))
                    })
                    .map_err(|e| format!("get_tree_data query: {e}"))?
                    .filter_map(|r| r.ok())
                    .collect();
                collected
            } else if start_ts <= 0 {
                let mut stmt = conn
                    .prepare(
                        "SELECT app, domain, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
                         FROM traffic_minute
                         GROUP BY app, domain",
                    )
                    .map_err(|e| format!("get_tree_data prepare: {e}"))?;
                let collected = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get::<_, i64>(2)?.max(0) as u64,
                            r.get::<_, i64>(3)?.max(0) as u64,
                        ))
                    })
                    .map_err(|e| format!("get_tree_data query: {e}"))?
                    .filter_map(|r| r.ok())
                    .collect();
                collected
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT app, domain, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
                         FROM traffic_minute
                         WHERE bucket_ts >= ?1 AND bucket_ts < ?2
                         GROUP BY app, domain",
                    )
                    .map_err(|e| format!("get_tree_data prepare: {e}"))?;
                let collected = stmt
                    .query_map(params![start_ts, end_val], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get::<_, i64>(2)?.max(0) as u64,
                            r.get::<_, i64>(3)?.max(0) as u64,
                        ))
                    })
                    .map_err(|e| format!("get_tree_data query: {e}"))?
                    .filter_map(|r| r.ok())
                    .collect();
                collected
            };

        let mut class_cache: HashMap<String, (String, String)> = HashMap::new();
        let mut apps_map: HashMap<String, (u64, u64, HashMap<String, (String, u64, u64, Vec<DomainEntry>)>)> =
            HashMap::new();

        for (app_name, dom, rx, tx) in rows_vec {
            let (svc_name, bucket) = class_cache
                .entry(dom.clone())
                .or_insert_with(|| classify_domain(&dom, &rules))
                .clone();
            let tot = rx + tx;
            let app_entry = apps_map
                .entry(app_name)
                .or_insert_with(|| (0, 0, HashMap::new()));
            app_entry.0 += rx;
            app_entry.1 += tx;
            let svc_entry = app_entry
                .2
                .entry(svc_name.clone())
                .or_insert_with(|| (bucket.clone(), 0, 0, Vec::new()));
            svc_entry.1 += rx;
            svc_entry.2 += tx;
            svc_entry.3.push(DomainEntry {
                pinned: pinned_set.contains(&dom),
                domain: dom,
                service: svc_name,
                bucket,
                rx_bytes: rx,
                tx_bytes: tx,
                total_bytes: tot,
            });
        }

        let mut result: Vec<AppEntry> = apps_map
            .into_iter()
            .map(|(app, (arx, atx, svcs_map))| {
                let mut services: Vec<ServiceEntry> = svcs_map
                    .into_iter()
                    .map(|(service, (bucket, srx, stx, mut domains))| {
                        domains.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.domain.cmp(&b.domain)));
                        ServiceEntry {
                            service,
                            bucket,
                            rx_bytes: srx,
                            tx_bytes: stx,
                            total_bytes: srx + stx,
                            domains,
                        }
                    })
                    .collect();
                services.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.service.cmp(&b.service)));
                AppEntry {
                    app,
                    rx_bytes: arx,
                    tx_bytes: atx,
                    total_bytes: arx + atx,
                    services,
                }
            })
            .collect();
        result.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.app.cmp(&b.app)));
        Ok(result)
    }

    pub fn get_pinned_stats(
        &self,
        today_start_ts: i64,
        cycle_start_ts: i64,
        now_ts: Option<i64>,
        live_domains: Option<&HashMap<String, LiveDomainStats>>,
    ) -> Result<Vec<PinnedStat>, String> {
        let pinned = self.list_pinned_domains()?;
        if pinned.is_empty() {
            return Ok(Vec::new());
        }
        let now_val = now_ts.unwrap_or_else(|| now_unix() + 60);
        let rules = self.list_domain_rules()?;
        let conn = self.connect(true)?;

        let placeholders: String = (0..pinned.len()).map(|_| "?").collect::<Vec<_>>().join(",");
        let dom_list: Vec<String> = pinned.iter().map(|p| p.domain.clone()).collect();

        let query_window = |start_ts: i64| -> Result<HashMap<String, (String, u64, u64)>, String> {
            let sql = format!(
                "SELECT domain, GROUP_CONCAT(DISTINCT app) AS apps, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
                 FROM traffic_minute
                 WHERE bucket_ts >= ? AND bucket_ts < ? AND domain IN ({placeholders})
                 GROUP BY domain"
            );
            let mut stmt = conn.prepare(&sql).map_err(|e| format!("pinned prepare: {e}"))?;
            let mut param_vals: Vec<rusqlite::types::Value> = Vec::with_capacity(dom_list.len() + 2);
            param_vals.push(start_ts.into());
            param_vals.push(now_val.into());
            for d in &dom_list {
                param_vals.push(d.clone().into());
            }
            let rows = stmt
                .query_map(params_from_iter(param_vals), |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, i64>(3)?.max(0) as u64,
                    ))
                })
                .map_err(|e| format!("pinned query: {e}"))?;
            let mut map = HashMap::new();
            for row in rows {
                let (d, apps, rx, tx) = row.map_err(|e| format!("pinned row: {e}"))?;
                map.insert(d, (apps, rx, tx));
            }
            Ok(map)
        };

        let today_map = query_window(today_start_ts)?;
        let cycle_map = if cycle_start_ts <= 0 && Self::has_rollup_table(&conn) {
            let sql = format!(
                "SELECT domain, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
                 FROM traffic_domain_totals
                 WHERE domain IN ({placeholders})
                 GROUP BY domain"
            );
            let mut stmt = conn.prepare(&sql).map_err(|e| format!("pinned rollup prepare: {e}"))?;
            let param_vals: Vec<rusqlite::types::Value> = dom_list.iter().cloned().map(Into::into).collect();
            let rows = stmt
                .query_map(params_from_iter(param_vals), |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        String::new(),
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                    ))
                })
                .map_err(|e| format!("pinned rollup query: {e}"))?;
            let mut map = HashMap::new();
            for row in rows {
                let (d, apps, rx, tx) = row.map_err(|e| format!("pinned rollup row: {e}"))?;
                map.insert(d, (apps, rx, tx));
            }
            map
        } else {
            query_window(cycle_start_ts)?
        };

        let mut out = Vec::with_capacity(pinned.len());
        for p in pinned {
            let (svc, auto_bucket) = classify_domain(&p.domain, &rules);
            let bucket = if p.promo_bucket.is_empty() {
                auto_bucket
            } else {
                p.promo_bucket.clone()
            };
            let tr = today_map.get(&p.domain);
            let cr = cycle_map.get(&p.domain);
            let lr = live_domains.and_then(|m| m.get(&p.domain));

            let apps = lr
                .and_then(|x| if x.apps.is_empty() { None } else { Some(x.apps.clone()) })
                .or_else(|| tr.and_then(|x| if x.0.is_empty() { None } else { Some(x.0.clone()) }))
                .or_else(|| cr.and_then(|x| if x.0.is_empty() { None } else { Some(x.0.clone()) }))
                .unwrap_or_else(|| "-".to_string());

            out.push(PinnedStat {
                domain: p.domain,
                label: if p.label.is_empty() { svc } else { p.label },
                bucket,
                apps,
                today_bytes: tr.map(|x| x.1 + x.2).unwrap_or(0),
                cycle_bytes: cr.map(|x| x.1 + x.2).unwrap_or(0),
                live_rx_bps: lr.map(|x| x.rx_bps).unwrap_or(0.0),
                live_tx_bps: lr.map(|x| x.tx_bps).unwrap_or(0.0),
                alert_bytes: p.alert_bytes,
            });
        }
        Ok(out)
    }

    /// Computes per-pool usage over `[start_ts, end_ts)` in ONE single SQLite query
    /// (and uses the ~1ms `traffic_domain_totals` rollup table for All-time queries!).
    pub fn get_pool_summaries(
        &self,
        start_ts: i64,
        end_ts: Option<i64>,
        include_disabled: bool,
    ) -> Result<Vec<PoolSummary>, String> {
        let pools = self.list_pools(include_disabled)?;
        let all_enabled: HashSet<String> = self
            .list_pools(false)?
            .into_iter()
            .map(|p| p.name)
            .collect();
        let rules = self.list_domain_rules()?;
        let need_ssid = pools.iter().any(|p| !p.ssid.is_empty() && p.ssid != "*");

        let conn = self.connect(true)?;
        let use_rollup = start_ts <= 0 && end_ts.is_none() && Self::has_rollup_table(&conn);

        let rows_vec: Vec<(Option<String>, String, u64, u64)> = if use_rollup {
            if need_ssid {
                let mut stmt = conn
                    .prepare("SELECT ssid, domain, rx_bytes, tx_bytes FROM traffic_domain_totals")
                    .map_err(|e| format!("pool rollup prepare: {e}"))?;
                let collected = stmt
                    .query_map([], |r| {
                        Ok((
                            Some(r.get::<_, String>(0)?),
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?.max(0) as u64,
                            r.get::<_, i64>(3)?.max(0) as u64,
                        ))
                    })
                    .map_err(|e| format!("pool rollup query: {e}"))?
                    .filter_map(|r| r.ok())
                    .collect();
                collected
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT domain, SUM(rx_bytes), SUM(tx_bytes)
                         FROM traffic_domain_totals
                         GROUP BY domain",
                    )
                    .map_err(|e| format!("pool rollup prepare: {e}"))?;
                let collected = stmt
                    .query_map([], |r| {
                        Ok((
                            None,
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?.max(0) as u64,
                            r.get::<_, i64>(2)?.max(0) as u64,
                        ))
                    })
                    .map_err(|e| format!("pool rollup query: {e}"))?
                    .filter_map(|r| r.ok())
                    .collect();
                collected
            }
        } else {
            let mut clauses = Vec::new();
            let mut pvals: Vec<rusqlite::types::Value> = Vec::new();
            if start_ts > 0 {
                clauses.push("bucket_ts >= ?");
                pvals.push(start_ts.into());
            }
            if let Some(end_val) = end_ts {
                clauses.push("bucket_ts < ?");
                pvals.push(end_val.into());
            }
            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", clauses.join(" AND "))
            };
            if need_ssid {
                let sql = format!(
                    "SELECT ssid, domain, SUM(rx_bytes), SUM(tx_bytes)
                     FROM traffic_minute{where_sql}
                     GROUP BY ssid, domain"
                );
                let mut stmt = conn.prepare(&sql).map_err(|e| format!("pool prepare: {e}"))?;
                let collected = stmt
                    .query_map(params_from_iter(pvals), |r| {
                        Ok((
                            Some(r.get::<_, String>(0)?),
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?.max(0) as u64,
                            r.get::<_, i64>(3)?.max(0) as u64,
                        ))
                    })
                    .map_err(|e| format!("pool query: {e}"))?
                    .filter_map(|r| r.ok())
                    .collect();
                collected
            } else {
                let sql = format!(
                    "SELECT domain, SUM(rx_bytes), SUM(tx_bytes)
                     FROM traffic_minute{where_sql}
                     GROUP BY domain"
                );
                let mut stmt = conn.prepare(&sql).map_err(|e| format!("pool prepare: {e}"))?;
                let collected = stmt
                    .query_map(params_from_iter(pvals), |r| {
                        Ok((
                            None,
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?.max(0) as u64,
                            r.get::<_, i64>(2)?.max(0) as u64,
                        ))
                    })
                    .map_err(|e| format!("pool query: {e}"))?
                    .filter_map(|r| r.ok())
                    .collect();
                collected
            }
        };

        struct PoolAcc {
            rx: u64,
            tx: u64,
            domains_seen: HashSet<String>,
            services: HashMap<String, (u64, u64, HashMap<String, (u64, u64)>)>,
        }

        let mut acc_map: HashMap<String, PoolAcc> = pools
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    PoolAcc {
                        rx: 0,
                        tx: 0,
                        domains_seen: HashSet::new(),
                        services: HashMap::new(),
                    },
                )
            })
            .collect();
        let pools_by_name: HashMap<String, &UsagePool> =
            pools.iter().map(|p| (p.name.clone(), p)).collect();
        let mut class_cache: HashMap<String, (String, String)> = HashMap::new();

        for (row_ssid, dom, rx, tx) in rows_vec {
            let (svc_name, eff_pool) = class_cache
                .entry(dom.clone())
                .or_insert_with(|| {
                    let (svc, raw_pool) = classify_domain(&dom, &rules);
                    let eff = if all_enabled.contains(&raw_pool) {
                        raw_pool
                    } else {
                        DEFAULT_POOL.to_string()
                    };
                    (svc, eff)
                })
                .clone();

            let target = match pools_by_name.get(&eff_pool) {
                Some(p) => p,
                None => continue,
            };
            if need_ssid && !target.ssid.is_empty() && target.ssid != "*" {
                if row_ssid.as_deref() != Some(target.ssid.as_str()) {
                    continue;
                }
            }

            let acc = acc_map.get_mut(&eff_pool).unwrap();
            acc.rx += rx;
            acc.tx += tx;
            if !dom.is_empty() && dom != "uncategorized" {
                acc.domains_seen.insert(dom.clone());
            }
            let svc_entry = acc
                .services
                .entry(svc_name)
                .or_insert_with(|| (0, 0, HashMap::new()));
            svc_entry.0 += rx;
            svc_entry.1 += tx;
            let d_entry = svc_entry.2.entry(dom).or_insert((0, 0));
            d_entry.0 += rx;
            d_entry.1 += tx;
        }

        let mut summaries = Vec::with_capacity(pools.len());
        for p in pools {
            let acc = acc_map.remove(&p.name).unwrap();
            let mut services: Vec<PoolServiceBreakdown> = acc
                .services
                .into_iter()
                .map(|(service, (srx, stx, doms_map))| {
                    let mut domains: Vec<PoolDomainBreakdown> = doms_map
                        .into_iter()
                        .map(|(domain, (drx, dtx))| PoolDomainBreakdown {
                            domain,
                            rx_bytes: drx,
                            tx_bytes: dtx,
                            total_bytes: drx + dtx,
                        })
                        .collect();
                    domains.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.domain.cmp(&b.domain)));
                    PoolServiceBreakdown {
                        service,
                        rx_bytes: srx,
                        tx_bytes: stx,
                        total_bytes: srx + stx,
                        domains,
                    }
                })
                .collect();
            services.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then(a.service.cmp(&b.service)));

            let total_bytes = acc.rx + acc.tx;
            let effective_used = total_bytes + p.offset_bytes;
            let has_cap = p.quota_bytes > 0;
            let cap_pct = if has_cap {
                (effective_used as f64 / p.quota_bytes as f64) * 100.0
            } else {
                0.0
            };
            let remaining_bytes = if has_cap {
                p.quota_bytes.saturating_sub(effective_used)
            } else {
                0
            };
            let site_count = services.len();
            let domain_count = acc.domains_seen.len();

            summaries.push(PoolSummary {
                name: p.name.clone(),
                ssid: p.ssid.clone(),
                enabled: p.enabled,
                offset_bytes: p.offset_bytes,
                quota_bytes: p.quota_bytes,
                pool: p,
                rx_bytes: acc.rx,
                tx_bytes: acc.tx,
                total_bytes,
                effective_used,
                has_cap,
                cap_pct,
                remaining_bytes,
                share_pct: 0.0,
                services,
                site_count,
                domain_count,
            });
        }

        let grand_total: u64 = summaries
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.total_bytes)
            .sum();
        if grand_total > 0 {
            for s in &mut summaries {
                if s.enabled {
                    s.share_pct = (s.total_bytes as f64 / grand_total as f64) * 100.0;
                }
            }
        }
        Ok(summaries)
    }

    /// Evaluates optional-cap pools over their cycle window for alert dispatch.
    pub fn get_cap_alert_summaries(&self, now_ts: i64) -> Result<Vec<CapAlertSummary>, String> {
        let pools: Vec<UsagePool> = self
            .list_pools(false)?
            .into_iter()
            .filter(|p| p.quota_bytes > 0)
            .collect();
        if pools.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for p in pools {
            let (c_start, c_end, c_key) = compute_cycle_window(&p, now_ts);
            let summaries = self.get_pool_summaries(c_start, Some(c_end), false)?;
            if let Some(s) = summaries.into_iter().find(|s| s.name == p.name) {
                out.push(CapAlertSummary {
                    pool: p,
                    effective_used: s.effective_used,
                    remaining_bytes: s.remaining_bytes,
                    cap_pct: s.cap_pct,
                    cycle_key: c_key,
                });
            }
        }
        Ok(out)
    }

    pub fn get_history_series(
        &self,
        granularity: &str,
        points: usize,
        ssid: Option<&str>,
        bucket: Option<&str>,
        app: Option<&str>,
        domain: Option<&str>,
        now_ts: Option<i64>,
    ) -> Result<Vec<(String, u64, u64)>, String> {
        let ts = now_ts.unwrap_or_else(now_unix);
        let now_dt = Local
            .timestamp_opt(ts, 0)
            .single()
            .unwrap_or_else(Local::now);
        let gran = granularity.to_ascii_lowercase();
        let pts = points.max(1);
        let mut slots: Vec<(String, i64, i64)> = Vec::with_capacity(pts);

        if gran == "hourly" {
            let cur_hour_ts = local_midnight(now_dt.date_naive()) + (now_dt.hour() as i64) * 3600;
            for i in (0..pts).rev() {
                let s = cur_hour_ts - (i as i64) * 3600;
                let e = s + 3600;
                let lbl = Local
                    .timestamp_opt(s, 0)
                    .single()
                    .map(|d| format!("{:02}", d.hour()))
                    .unwrap_or_else(|| "00".to_string());
                slots.push((lbl, s, e));
            }
        } else if gran == "daily" {
            let today = now_dt.date_naive();
            for i in (0..pts).rev() {
                let d = today - ChronoDuration::days(i as i64);
                let s = local_midnight(d);
                let e = local_midnight(d + ChronoDuration::days(1));
                slots.push((format!("{:02}", d.day()), s, e));
            }
        } else {
            let y = now_dt.year();
            let m = now_dt.month() as i32;
            let mut month_starts = Vec::with_capacity(pts);
            for i in 0..pts as i32 {
                let mut cm = m - i;
                let mut cy = y;
                while cm <= 0 {
                    cm += 12;
                    cy -= 1;
                }
                let s_date = NaiveDate::from_ymd_opt(cy, cm as u32, 1).unwrap();
                let (ny, nm) = if cm == 12 { (cy + 1, 1) } else { (cy, cm + 1) };
                let e_date = NaiveDate::from_ymd_opt(ny, nm as u32, 1).unwrap();
                let lbl = s_date.format("%b").to_string();
                month_starts.push((lbl, local_midnight(s_date), local_midnight(e_date)));
            }
            month_starts.reverse();
            slots = month_starts;
        }

        let min_ts = slots.first().map(|s| s.1).unwrap_or(0);
        let max_ts = slots.last().map(|s| s.2).unwrap_or(ts + 60);

        let mut sql = String::from(
            "SELECT bucket_ts, domain, rx_bytes, tx_bytes FROM traffic_minute WHERE bucket_ts >= ? AND bucket_ts < ?",
        );
        let mut pvals: Vec<rusqlite::types::Value> = vec![min_ts.into(), max_ts.into()];
        if let Some(s) = ssid.filter(|s| !s.is_empty() && *s != "*") {
            sql.push_str(" AND ssid = ?");
            pvals.push(s.to_string().into());
        }
        if let Some(a) = app.filter(|a| !a.is_empty()) {
            sql.push_str(" AND app = ?");
            pvals.push(a.to_string().into());
        }
        if let Some(d) = domain.filter(|d| !d.is_empty()) {
            sql.push_str(" AND domain = ?");
            pvals.push(d.to_string().into());
        }

        let rules = if bucket.is_some() {
            self.list_domain_rules()?
        } else {
            Vec::new()
        };
        let conn = self.connect(true)?;
        let mut stmt = conn.prepare(&sql).map_err(|e| format!("history prepare: {e}"))?;
        let rows = stmt
            .query_map(params_from_iter(pvals), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?.max(0) as u64,
                    r.get::<_, i64>(3)?.max(0) as u64,
                ))
            })
            .map_err(|e| format!("history query: {e}"))?;

        let mut rx_bins = vec![0u64; slots.len()];
        let mut tx_bins = vec![0u64; slots.len()];
        let mut bucket_cache: HashMap<String, String> = HashMap::new();

        for row in rows {
            let (bts, dom, rx, tx) = row.map_err(|e| format!("history row: {e}"))?;
            if let Some(target_bucket) = bucket {
                let dom_bucket = bucket_cache
                    .entry(dom.clone())
                    .or_insert_with(|| classify_domain(&dom, &rules).1);
                if dom_bucket != target_bucket {
                    continue;
                }
            }
            for (idx, &(_, s_ts, e_ts)) in slots.iter().enumerate() {
                if bts >= s_ts && bts < e_ts {
                    rx_bins[idx] += rx;
                    tx_bins[idx] += tx;
                    break;
                }
            }
        }

        Ok(slots
            .into_iter()
            .enumerate()
            .map(|(i, (lbl, _, _))| (lbl, rx_bins[i], tx_bins[i]))
            .collect())
    }

    pub fn was_alert_sent(&self, bucket_key: &str, cycle_key: &str, threshold_pct: i32) -> bool {
        let conn = match self.connect(true) {
            Ok(c) => c,
            Err(_) => return false,
        };
        conn.query_row(
            "SELECT 1 FROM alert_log WHERE bucket_key = ?1 AND cycle_key = ?2 AND threshold_pct = ?3",
            params![bucket_key, cycle_key, threshold_pct],
            |_| Ok(()),
        )
        .is_ok()
    }

    pub fn mark_alert_sent(
        &self,
        bucket_key: &str,
        cycle_key: &str,
        threshold_pct: i32,
        now_ts: Option<i64>,
    ) -> Result<(), String> {
        let ts = now_ts.unwrap_or_else(now_unix);
        let conn = self.connect(false)?;
        conn.execute(
            "INSERT OR IGNORE INTO alert_log (bucket_key, cycle_key, threshold_pct, sent_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![bucket_key, cycle_key, threshold_pct, ts],
        )
        .map_err(|e| format!("mark_alert_sent: {e}"))?;
        Ok(())
    }

    pub fn export_traffic(&self, fmt: &str, start_ts: i64, end_ts: Option<i64>) -> Result<String, String> {
        let end_val = end_ts.unwrap_or_else(|| now_unix() + 60);
        let rules = self.list_domain_rules()?;
        let conn = self.connect(true)?;
        let mut stmt = conn
            .prepare(
                "SELECT ssid, iface, app, domain, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
                 FROM traffic_minute
                 WHERE bucket_ts >= ?1 AND bucket_ts < ?2
                 GROUP BY ssid, iface, app, domain
                 ORDER BY (rx + tx) DESC",
            )
            .map_err(|e| format!("export prepare: {e}"))?;
        let rows = stmt
            .query_map(params![start_ts, end_val], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?.max(0) as u64,
                    r.get::<_, i64>(5)?.max(0) as u64,
                ))
            })
            .map_err(|e| format!("export query: {e}"))?;

        let mut records = Vec::new();
        for row in rows {
            let (ssid, iface, app, dom, rx, tx) = row.map_err(|e| format!("export row: {e}"))?;
            let (svc, bucket) = classify_domain(&dom, &rules);
            records.push(ExportRecord {
                ssid,
                iface,
                app,
                service: svc,
                promo_bucket: bucket,
                domain: dom,
                rx_bytes: rx,
                tx_bytes: tx,
                total_bytes: rx + tx,
            });
        }

        if fmt.eq_ignore_ascii_case("json") {
            return serde_json::to_string_pretty(&records)
                .map_err(|e| format!("JSON serialize failed: {e}"));
        }

        let mut out = String::from("ssid,iface,app,service,promo_bucket,domain,rx_bytes,tx_bytes,total_bytes\n");
        let csv_esc = |s: &str| -> String {
            if s.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.to_string()
            }
        };
        for r in records {
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{}\n",
                csv_esc(&r.ssid),
                csv_esc(&r.iface),
                csv_esc(&r.app),
                csv_esc(&r.service),
                csv_esc(&r.promo_bucket),
                csv_esc(&r.domain),
                r.rx_bytes,
                r.tx_bytes,
                r.total_bytes
            ));
        }
        Ok(out)
    }
}

/// Builds a map of pool name (lowercased) -> rules from `custom_rules` + built-ins.
pub fn build_all_pool_rules_index(
    pool_names: &[String],
    custom_rules: &[DomainRule],
) -> BTreeMap<String, Vec<PoolRuleView>> {
    let mut map = BTreeMap::new();
    for name in pool_names {
        let key = name.trim().to_ascii_lowercase();
        map.insert(
            key,
            UsageStore::build_pool_rules_from_slice(name, custom_rules, true),
        );
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_pools_rollup_custom_maker_and_tree() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("usage.db");
        let store = UsageStore::new(Some(db.to_str().unwrap())).unwrap();
        let now = now_unix();

        store
            .record_traffic(
                now,
                "HomeWiFi",
                "wlan0",
                &[
                    ("chrome".into(), "rr3---sn-1.googlevideo.com".into(), 6_500_000_000, 100_000_000),
                    ("chrome".into(), "www.youtube.com".into(), 20_000_000, 5_000_000),
                    ("chrome".into(), "www.facebook.com".into(), 400_000_000, 40_000_000),
                    ("chrome".into(), "chat.openai.com".into(), 300_000_000, 50_000_000),
                ],
            )
            .unwrap();

        let summaries = store.get_pool_summaries(0, None, false).unwrap();
        let by_name: HashMap<_, _> = summaries.into_iter().map(|s| (s.name.clone(), s)).collect();
        assert_eq!(by_name["GoWATCH"].total_bytes, 6_625_000_000);
        assert_eq!(by_name["GoWATCH"].site_count, 1);
        assert_eq!(by_name["GoWATCH"].services[0].service, "YouTube");
        assert!(!by_name["GoWATCH"].has_cap);
        assert_eq!(by_name["GoSHARE"].total_bytes, 440_000_000);

        // Custom pool maker
        let pool = store
            .create_or_update_custom_pool("AI", "HomeWiFi", &["*.openai.com".into()], None, true)
            .unwrap();
        assert_eq!(pool.name, "AI");
        assert_eq!(pool.quota_bytes, 0);

        let after = store.get_pool_summaries(0, None, false).unwrap();
        let ai = after.iter().find(|s| s.name == "AI").unwrap();
        assert_eq!(ai.total_bytes, 350_000_000);
        assert_eq!(ai.site_count, 1);

        // Default All-Access protected from deletion; custom pool deletion cleans up rules
        assert!(!store.delete_pool(DEFAULT_POOL).unwrap());
        assert!(store.delete_pool("AI").unwrap());
        assert!(store.list_pool_rules("AI", false).unwrap().is_empty());

        // Pin & tree
        store.pin_domain("www.youtube.com", "", "", 0).unwrap();
        assert!(store.is_pinned("www.youtube.com").unwrap());
        let tree = store.get_tree_data(now - 3600, Some(now + 120), None).unwrap();
        assert_eq!(tree[0].app, "chrome");
        assert_eq!(tree[0].services[0].service, "YouTube");
    }
}
