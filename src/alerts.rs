//! Optional cap & pinned-domain desktop notification dispatch via `notify-send`.

use std::ffi::CStr;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{Datelike, Local, TimeZone};

use crate::pools::{format_bytes, local_midnight};
use crate::store::{now_unix, UsageStore};

fn uid_to_username(uid: u32) -> Option<String> {
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        CStr::from_ptr((*pw).pw_name).to_str().ok().map(|s| s.to_string())
    }
}

fn find_user_dbus_env() -> (Option<u32>, Option<String>, Option<String>) {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        return (
            Some(unsafe { libc::getuid() }),
            None,
            std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
        );
    }

    if let Ok(sudo_uid) = std::env::var("SUDO_UID") {
        if let Ok(uid) = sudo_uid.parse::<u32>() {
            let bus = format!("/run/user/{uid}/bus");
            if Path::new(&bus).exists() {
                return (Some(uid), uid_to_username(uid), Some(format!("unix:path={bus}")));
            }
        }
    }

    if let Ok(entries) = fs::read_dir("/run/user") {
        let mut uids: Vec<u32> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter(|&uid| uid >= 1000)
            .collect();
        uids.sort();
        for uid in uids {
            let bus = format!("/run/user/{uid}/bus");
            if Path::new(&bus).exists() {
                return (Some(uid), uid_to_username(uid), Some(format!("unix:path={bus}")));
            }
        }
    }
    (None, None, None)
}

pub fn send_desktop_notification(title: &str, body: &str, urgency: &str) -> bool {
    let euid = unsafe { libc::geteuid() };
    let (uid, uname, bus_addr) = find_user_dbus_env();

    if euid == 0 {
        if let Some(user) = uname {
            let mut cmd = Command::new("runuser");
            cmd.args(["-u", &user, "--", "env"]);
            if let Some(bus) = &bus_addr {
                cmd.arg(format!("DBUS_SESSION_BUS_ADDRESS={bus}"));
            }
            if let Some(u) = uid {
                cmd.arg(format!("XDG_RUNTIME_DIR=/run/user/{u}"));
            }
            cmd.args(["notify-send", "-a", "netusage", "-u", urgency, title, body])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            return cmd.status().is_ok();
        }
    }

    let mut cmd = Command::new("notify-send");
    if let Some(bus) = &bus_addr {
        cmd.env("DBUS_SESSION_BUS_ADDRESS", bus);
    }
    cmd.args(["-a", "netusage", "-u", urgency, title, body])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.status().is_ok()
}

pub fn evaluate_and_dispatch_alerts<F>(
    store: &UsageStore,
    now_ts: Option<i64>,
    mut sender: F,
) -> Vec<String>
where
    F: FnMut(&str, &str, &str) -> bool,
{
    let ts = now_ts.unwrap_or_else(now_unix);
    let mut fired = Vec::new();

    if let Ok(cap_summaries) = store.get_cap_alert_summaries(ts) {
        for s in cap_summaries {
            let mut thresholds = s.pool.alert_pcts.clone();
            thresholds.sort();
            for thresh in thresholds {
                if s.cap_pct >= thresh as f64 && !store.was_alert_sent(&s.pool.name, &s.cycle_key, thresh) {
                    let urgency = if thresh >= 95 { "critical" } else { "normal" };
                    let title = format!("netusage: {} at {:.0}%", s.pool.name, s.cap_pct);
                    let body = format!(
                        "{} / {} used ({} left)",
                        format_bytes(s.effective_used as f64),
                        format_bytes(s.pool.quota_bytes as f64),
                        format_bytes(s.remaining_bytes as f64),
                    );
                    if sender(&title, &body, urgency) {
                        let _ = store.mark_alert_sent(&s.pool.name, &s.cycle_key, thresh, Some(ts));
                        fired.push(format!("{}@{}%", s.pool.name, thresh));
                    }
                }
            }
        }
    }

    // Optional pinned domain daily alerts
    let now_dt = Local.timestamp_opt(ts, 0).single().unwrap_or_else(Local::now);
    let today = now_dt.date_naive();
    let today_start = local_midnight(today);
    let day_key = format!("daily-{:04}-{:02}-{:02}", today.year(), today.month(), today.day());
    if let Ok(pinned) = store.get_pinned_stats(today_start, today_start, Some(ts + 60), None) {
        for p in pinned {
            if p.alert_bytes > 0 && p.today_bytes >= p.alert_bytes {
                let alert_key = format!("pin:{}", p.domain);
                if !store.was_alert_sent(&alert_key, &day_key, 100) {
                    let title = format!("netusage: Pinned domain {}", p.domain);
                    let body = format!(
                        "Used {} today (limit {})",
                        format_bytes(p.today_bytes as f64),
                        format_bytes(p.alert_bytes as f64),
                    );
                    if sender(&title, &body, "normal") {
                        let _ = store.mark_alert_sent(&alert_key, &day_key, 100, Some(ts));
                        fired.push(alert_key);
                    }
                }
            }
        }
    }

    fired
}
