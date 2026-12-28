//! systemd service status, journal log reader, live stats JSON reader, and `/proc` resource sampler.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::store::{expand_tilde, resolve_stats_path};

pub const SYSTEM_UNIT_NAME: &str = "netusage-collector.service";
pub const USER_UNIT_NAME: &str = "netusage-collector.service";
pub const SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/netusage-collector.service";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpeedSample {
    #[serde(default)]
    pub ts: i64,
    #[serde(default)]
    pub rx_bps: f64,
    #[serde(default)]
    pub tx_bps: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveDomainStats {
    #[serde(default)]
    pub rx_bps: f64,
    #[serde(default)]
    pub tx_bps: f64,
    #[serde(default)]
    pub apps: String,
    #[serde(default)]
    pub bucket: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveStats {
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub primary_iface: String,
    #[serde(default)]
    pub primary_ssid: String,
    #[serde(default)]
    pub primary_type: String,
    #[serde(default)]
    pub rx_bps: f64,
    #[serde(default)]
    pub tx_bps: f64,
    #[serde(default)]
    pub speed_history: Vec<SpeedSample>,
    #[serde(default)]
    pub live_domains: HashMap<String, LiveDomainStats>,
    #[serde(default)]
    pub sniffer_active: bool,
    #[serde(default)]
    pub sniffer_error: String,
    #[serde(default)]
    pub dns_hits: u64,
    #[serde(default)]
    pub sni_hits: u64,
    #[serde(skip)]
    pub stale: bool,
}

#[derive(Debug, Clone)]
pub struct ServiceStatus {
    pub unit: String,
    pub scope: String,
    #[allow(dead_code)]
    pub installed: bool,
    pub active: String,
    pub enabled: String,
    pub pid: Option<u32>,
    pub since: Option<String>,
}

impl Default for ServiceStatus {
    fn default() -> Self {
        Self {
            unit: SYSTEM_UNIT_NAME.to_string(),
            scope: "system".to_string(),
            installed: false,
            active: "unknown".to_string(),
            enabled: "unknown".to_string(),
            pid: None,
            since: None,
        }
    }
}

pub fn read_live_stats(explicit_path: Option<&str>) -> Option<LiveStats> {
    let path = resolve_stats_path(explicit_path);
    let raw = fs::read_to_string(&path).ok()?;
    let mut stats: LiveStats = serde_json::from_str(&raw).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    stats.stale = if stats.timestamp > 0.0 {
        (now - stats.timestamp) > 6.0
    } else {
        true
    };
    Some(stats)
}

fn run_systemctl(args: &[&str], user: bool) -> (i32, String, String) {
    let mut cmd = Command::new("systemctl");
    if user {
        cmd.arg("--user");
    }
    cmd.args(args);
    match cmd.output() {
        Ok(out) => (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ),
        Err(e) => (1, String::new(), e.to_string()),
    }
}

pub fn get_service_status() -> ServiceStatus {
    let use_user = !Path::new(SYSTEM_UNIT_PATH).exists();
    let unit = if use_user { USER_UNIT_NAME } else { SYSTEM_UNIT_NAME };
    let user_unit_path = expand_tilde(&format!("~/.config/systemd/user/{USER_UNIT_NAME}"));
    let installed = Path::new(SYSTEM_UNIT_PATH).exists() || Path::new(&user_unit_path).exists();

    let mut info = ServiceStatus {
        unit: unit.to_string(),
        scope: if use_user { "user" } else { "system" }.to_string(),
        installed,
        active: "unknown".to_string(),
        enabled: "unknown".to_string(),
        pid: None,
        since: None,
    };

    let (rc, out, _) = run_systemctl(
        &[
            "show",
            unit,
            "--property=ActiveState,UnitFileState,MainPID,ActiveEnterTimestamp",
        ],
        use_user,
    );
    if rc == 0 {
        for line in out.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "ActiveState" if !v.is_empty() => info.active = v.to_string(),
                    "UnitFileState" if !v.is_empty() => info.enabled = v.to_string(),
                    "MainPID" => {
                        if let Ok(p) = v.parse::<u32>() {
                            if p > 0 {
                                info.pid = Some(p);
                            }
                        }
                    }
                    "ActiveEnterTimestamp" if !v.is_empty() => info.since = Some(v.to_string()),
                    _ => {}
                }
            }
        }
    }
    info
}

pub fn control_service(action: &str) -> (bool, String) {
    if !matches!(action, "start" | "stop" | "restart" | "enable" | "disable") {
        return (false, format!("Unsupported action: {action}"));
    }
    let use_user = !Path::new(SYSTEM_UNIT_PATH).exists();
    let unit = if use_user { USER_UNIT_NAME } else { SYSTEM_UNIT_NAME };
    let euid = unsafe { libc::geteuid() };

    let mut cmd = if !use_user && euid != 0 {
        let mut c = Command::new("sudo");
        c.arg("systemctl");
        c
    } else {
        let mut c = Command::new("systemctl");
        if use_user {
            c.arg("--user");
        }
        c
    };
    cmd.args([action, unit]);

    match cmd.output() {
        Ok(out) => {
            if out.status.success() {
                (true, format!("Service {action} OK ({unit})"))
            } else {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let msg = if !err.is_empty() {
                    err
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("Failed to {action}")
                };
                (false, msg)
            }
        }
        Err(e) => (false, e.to_string()),
    }
}

pub fn get_service_logs(lines: usize) -> Vec<String> {
    let use_user = !Path::new(SYSTEM_UNIT_PATH).exists();
    let mut cmd = Command::new("journalctl");
    if use_user {
        cmd.arg("--user");
    }
    cmd.args([
        "-u",
        SYSTEM_UNIT_NAME,
        "-n",
        &lines.max(10).to_string(),
        "--no-pager",
        "-o",
        "short",
    ]);
    match cmd.output() {
        Ok(out) => {
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return vec![if err.is_empty() {
                    "No logs available yet.".to_string()
                } else {
                    err
                }];
            }
            let out_lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| l.to_string())
                .collect();
            if out_lines.is_empty() {
                vec!["No journal entries yet.".to_string()]
            } else {
                out_lines
            }
        }
        Err(e) => vec![format!("Error reading logs: {e}")],
    }
}

#[derive(Debug, Clone, Default)]
pub struct DaemonProcStats {
    pub rss_mb: Option<f64>,
    pub cpu_pct: Option<f64>,
}

pub struct ProcResourceSampler {
    last_cpu_ticks: Option<u64>,
    last_wall: Option<Instant>,
    clk_tck: f64,
}

impl Default for ProcResourceSampler {
    fn default() -> Self {
        let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        Self {
            last_cpu_ticks: None,
            last_wall: None,
            clk_tck: if tck > 0 { tck as f64 } else { 100.0 },
        }
    }
}

impl ProcResourceSampler {
    pub fn sample(&mut self, pid: Option<u32>) -> DaemonProcStats {
        let pid = match pid {
            Some(p) if p > 0 => p,
            _ => {
                self.last_cpu_ticks = None;
                self.last_wall = None;
                return DaemonProcStats::default();
            }
        };
        let stat_path = format!("/proc/{pid}/stat");
        if !Path::new(&stat_path).exists() {
            self.last_cpu_ticks = None;
            self.last_wall = None;
            return DaemonProcStats::default();
        }

        let mut rss_mb = None;
        if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<f64>() {
                            rss_mb = Some((kb / 1024.0 * 10.0).round() / 10.0);
                        }
                    }
                    break;
                }
            }
        }

        let mut cpu_pct = None;
        if let Ok(stat) = fs::read_to_string(&stat_path) {
            // Comm field in /proc/pid/stat is enclosed in parens and may contain spaces
            if let Some(after_comm) = stat.rsplit_once(')').map(|(_, r)| r) {
                let fields: Vec<&str> = after_comm.split_whitespace().collect();
                // fields[0] is state (field 3 overall), so utime (14) = fields[11], stime (15) = fields[12]
                if fields.len() > 12 {
                    if let (Ok(utime), Ok(stime)) = (fields[11].parse::<u64>(), fields[12].parse::<u64>()) {
                        let total = utime + stime;
                        let now = Instant::now();
                        if let (Some(prev_ticks), Some(prev_wall)) = (self.last_cpu_ticks, self.last_wall) {
                            let dt = now.duration_since(prev_wall).as_secs_f64().max(0.05);
                            let d_ticks = total.saturating_sub(prev_ticks) as f64;
                            let pct = ((d_ticks / self.clk_tck) / dt) * 100.0;
                            cpu_pct = Some((pct * 10.0).round() / 10.0);
                        }
                        self.last_cpu_ticks = Some(total);
                        self.last_wall = Some(now);
                    }
                }
            }
        }

        DaemonProcStats { rss_mb, cpu_pct }
    }
}
