//! Domain-to-service classification, usage pools, cycle windows, and byte formatting.

use chrono::{Datelike, Duration, Local, NaiveDate, TimeZone};
use serde::{Deserialize, Serialize};

pub const DEFAULT_POOL: &str = "All-Access";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRule {
    pub pattern: String,
    pub service: String,
    pub bucket: String,
    pub priority: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsagePool {
    pub name: String,
    pub ssid: String,
    pub quota_bytes: u64,
    pub offset_bytes: u64,
    pub reset_mode: String,
    pub reset_day: i32,
    pub promo_days: i32,
    pub start_ts: i64,
    pub alert_pcts: Vec<i32>,
    pub enabled: bool,
}

impl UsagePool {
    pub fn new_capless(name: impl Into<String>, ssid: impl Into<String>, now_ts: i64) -> Self {
        Self {
            name: name.into(),
            ssid: ssid.into(),
            quota_bytes: 0,
            offset_bytes: 0,
            reset_mode: "monthly".to_string(),
            reset_day: 1,
            promo_days: 30,
            start_ts: now_ts,
            alert_pcts: vec![75, 90, 100],
            enabled: true,
        }
    }
}

/// Built-in service & usage pool rules: `(pattern, service, pool, priority)`.
pub const BUILTIN_DOMAIN_RULES: &[(&str, &str, &str, i32)] = &[
    // GoWATCH (Video & Streaming)
    ("*.googlevideo.com", "YouTube", "GoWATCH", 10),
    ("*.youtube.com", "YouTube", "GoWATCH", 10),
    ("youtube.com", "YouTube", "GoWATCH", 10),
    ("youtu.be", "YouTube", "GoWATCH", 10),
    ("*.ytimg.com", "YouTube", "GoWATCH", 10),
    ("*.youtube-nocookie.com", "YouTube", "GoWATCH", 10),
    ("*.netflix.com", "Netflix", "GoWATCH", 10),
    ("*.nflxvideo.net", "Netflix", "GoWATCH", 10),
    ("*.nflximg.net", "Netflix", "GoWATCH", 10),
    ("*.nflxso.net", "Netflix", "GoWATCH", 10),
    ("*.viu.com", "Viu", "GoWATCH", 10),
    ("*.disneyplus.com", "Disney+", "GoWATCH", 10),
    ("*.dssott.com", "Disney+", "GoWATCH", 10),
    ("*.primevideo.com", "Prime Video", "GoWATCH", 10),
    ("*.aiv-cdn.net", "Prime Video", "GoWATCH", 10),
    ("*.twitch.tv", "Twitch", "GoWATCH", 10),
    ("*.ttvnw.net", "Twitch", "GoWATCH", 10),
    ("*.iwanttfc.com", "iWantTFC", "GoWATCH", 10),
    // GoSHARE (Social)
    ("*.facebook.com", "Facebook", "GoSHARE", 10),
    ("facebook.com", "Facebook", "GoSHARE", 10),
    ("*.fbcdn.net", "Facebook", "GoSHARE", 10),
    ("*.fbsbx.com", "Facebook", "GoSHARE", 10),
    ("*.messenger.com", "Messenger", "GoSHARE", 10),
    ("*.instagram.com", "Instagram", "GoSHARE", 10),
    ("*.cdninstagram.com", "Instagram", "GoSHARE", 10),
    ("*.tiktok.com", "TikTok", "GoSHARE", 10),
    ("*.tiktokcdn.com", "TikTok", "GoSHARE", 10),
    ("*.tiktokv.com", "TikTok", "GoSHARE", 10),
    ("*.byteoversea.com", "TikTok", "GoSHARE", 10),
    ("*.x.com", "X / Twitter", "GoSHARE", 10),
    ("*.twitter.com", "X / Twitter", "GoSHARE", 10),
    ("*.twimg.com", "X / Twitter", "GoSHARE", 10),
    // GoPLAY (Gaming)
    ("*.steampowered.com", "Steam", "GoPLAY", 10),
    ("*.steamstatic.com", "Steam", "GoPLAY", 10),
    ("*.steamcontent.com", "Steam", "GoPLAY", 10),
    ("*.riotgames.com", "Riot Games", "GoPLAY", 10),
    ("*.mobilelegends.com", "Mobile Legends", "GoPLAY", 10),
    ("*.hoyoverse.com", "HoYoverse", "GoPLAY", 10),
    ("*.mihoyo.com", "HoYoverse", "GoPLAY", 10),
    // Common non-locked services (tagged cleanly under All-Access)
    ("*.discord.com", "Discord", DEFAULT_POOL, 20),
    ("*.discordapp.com", "Discord", DEFAULT_POOL, 20),
    ("*.discord.gg", "Discord", DEFAULT_POOL, 20),
    ("*.discordapp.net", "Discord", DEFAULT_POOL, 20),
    ("*.github.com", "GitHub", DEFAULT_POOL, 20),
    ("*.githubusercontent.com", "GitHub", DEFAULT_POOL, 20),
    ("*.spotify.com", "Spotify", DEFAULT_POOL, 20),
    ("*.scdn.co", "Spotify", DEFAULT_POOL, 20),
    ("*.google.com", "Google", DEFAULT_POOL, 30),
    ("*.googleapis.com", "Google APIs", DEFAULT_POOL, 30),
    ("*.gstatic.com", "Google", DEFAULT_POOL, 30),
    ("*.archlinux.org", "Arch / CachyOS", DEFAULT_POOL, 20),
    ("*.cachyos.org", "Arch / CachyOS", DEFAULT_POOL, 20),
    ("*.cloudflare.com", "Cloudflare", DEFAULT_POOL, 30),
    ("*.reddit.com", "Reddit", DEFAULT_POOL, 20),
    ("*.redd.it", "Reddit", DEFAULT_POOL, 20),
];

pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Simple wildcard matcher supporting `*` and `?` (case-insensitive on normalized strings).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().collect();
    let t: Vec<u8> = text.bytes().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn matches_pattern(domain: &str, pattern: &str) -> bool {
    let pat = normalize_domain(pattern);
    if pat.is_empty() {
        return false;
    }
    if let Some(base) = pat.strip_prefix("*.") {
        if !base.contains('*') && !base.contains('?') {
            return domain == base
                || (domain.len() > base.len()
                    && domain.ends_with(base)
                    && domain.as_bytes()[domain.len() - base.len() - 1] == b'.');
        }
    }
    if pat.contains('*') || pat.contains('?') {
        return glob_match(&pat, domain);
    }
    domain == pat
}

pub fn infer_service_name(domain: &str) -> String {
    let dom = normalize_domain(domain);
    if dom.is_empty() || dom == "uncategorized" || dom == "unknown" {
        return "Uncategorized".to_string();
    }
    let parts: Vec<&str> = dom.split('.').collect();
    if parts.len() >= 3
        && matches!(parts[parts.len() - 2], "co" | "com" | "net" | "org")
        && parts[parts.len() - 1].len() == 2
    {
        return parts[parts.len() - 3..].join(".");
    }
    if parts.len() >= 2 {
        return parts[parts.len() - 2..].join(".");
    }
    dom
}

/// Classifies an exact domain into `(service_name, pool_name)`.
/// Custom rules take precedence over built-in rules; more specific patterns win ties.
pub fn classify_domain(domain: &str, custom_rules: &[DomainRule]) -> (String, String) {
    let dom = normalize_domain(domain);
    if dom.is_empty() || dom == "uncategorized" || dom == "unknown" {
        return ("Uncategorized".to_string(), DEFAULT_POOL.to_string());
    }

    if !custom_rules.is_empty() {
        let mut best: Option<(i32, usize, &DomainRule)> = None;
        for rule in custom_rules {
            if matches_pattern(&dom, &rule.pattern) {
                let cand = (rule.priority, rule.pattern.len(), rule);
                let better = match best {
                    None => true,
                    Some((bp, blen, _)) => cand.0 < bp || (cand.0 == bp && cand.1 > blen),
                };
                if better {
                    best = Some(cand);
                }
            }
        }
        if let Some((_, _, winner)) = best {
            return (winner.service.clone(), winner.bucket.clone());
        }
    }

    let mut best_bi: Option<(i32, usize, &str, &str)> = None;
    for &(pat, svc, pool, prio) in BUILTIN_DOMAIN_RULES {
        if matches_pattern(&dom, pat) {
            let better = match best_bi {
                None => true,
                Some((bp, blen, _, _)) => prio < bp || (prio == bp && pat.len() > blen),
            };
            if better {
                best_bi = Some((prio, pat.len(), svc, pool));
            }
        }
    }
    if let Some((_, _, svc, pool)) = best_bi {
        return (svc.to_string(), pool.to_string());
    }

    (infer_service_name(&dom), DEFAULT_POOL.to_string())
}

/// Computes `(cycle_start_ts, cycle_end_ts, cycle_key)` for optional cap alert deduplication.
pub fn compute_cycle_window(pool: &UsagePool, now_ts: i64) -> (i64, i64, String) {
    let now_dt = Local
        .timestamp_opt(now_ts, 0)
        .single()
        .unwrap_or_else(Local::now);
    let mode = pool.reset_mode.to_ascii_lowercase();

    if mode == "daily" {
        let date = now_dt.date_naive();
        let start = local_midnight(date);
        let end = start + 86400;
        return (start, end, format!("daily-{:04}-{:02}-{:02}", date.year(), date.month(), date.day()));
    }

    if mode == "multi_day" {
        let days = pool.promo_days.max(1) as i64;
        let anchor_raw = if pool.start_ts > 0 {
            pool.start_ts
        } else {
            local_midnight(now_dt.date_naive())
        };
        let anchor_ts = (anchor_raw / 60) * 60;
        let span_sec = days * 86400;
        let elapsed = (now_ts - anchor_ts).max(0);
        let idx = elapsed / span_sec;
        let start_ts = anchor_ts + idx * span_sec;
        let end_ts = start_ts + span_sec;
        return (start_ts, end_ts, format!("multi-{}d-{}", days, start_ts));
    }

    let day = pool.reset_day.clamp(1, 31) as u32;
    let year = now_dt.year();
    let month = now_dt.month();

    let clamp_date = |y: i32, m: u32, d: u32| -> NaiveDate {
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        let next_first = NaiveDate::from_ymd_opt(ny, nm, 1).unwrap();
        let last_day = (next_first - Duration::days(1)).day();
        NaiveDate::from_ymd_opt(y, m, d.min(last_day)).unwrap()
    };

    let cur_reset_date = clamp_date(year, month, day);
    let cur_reset_ts = local_midnight(cur_reset_date);
    let (start_date, end_date) = if now_ts < cur_reset_ts {
        let (py, pm) = if month == 1 { (year - 1, 12) } else { (year, month - 1) };
        (clamp_date(py, pm, day), cur_reset_date)
    } else {
        let (ny, nm) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
        (cur_reset_date, clamp_date(ny, nm, day))
    };

    (
        local_midnight(start_date),
        local_midnight(end_date),
        format!("monthly-{:04}-{:02}-{:02}", start_date.year(), start_date.month(), start_date.day()),
    )
}

pub fn local_midnight(date: NaiveDate) -> i64 {
    let naive = date.and_hms_opt(0, 0, 0).unwrap();
    Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|dt| dt.timestamp())
        .unwrap_or(0)
}

pub fn compute_counter_delta(prev_val: Option<u64>, curr_val: u64) -> u64 {
    match prev_val {
        None => 0,
        Some(prev) => {
            if curr_val >= prev {
                curr_val - prev
            } else {
                curr_val
            }
        }
    }
}

/// Formats byte counts using decimal SI units (matching carrier GB).
pub fn format_bytes(num_bytes: f64) -> String {
    let mut val = num_bytes.max(0.0);
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut idx = 0usize;
    while val >= 1000.0 && idx < units.len() - 1 {
        val /= 1000.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} B", val.round() as u64)
    } else if val >= 100.0 {
        format!("{:.0} {}", val, units[idx])
    } else if val >= 10.0 {
        format!("{:.1} {}", val, units[idx])
    } else {
        format!("{:.2} {}", val, units[idx])
    }
}

pub fn format_speed(bytes_per_sec: f64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

/// Parses human sizes like `"8GB"`, `"500 MB"`, `"1.5 GiB"`, or raw bytes into integer bytes.
pub fn parse_size_to_bytes(text: &str) -> Result<u64, String> {
    let s = text.trim().to_ascii_uppercase();
    if s.is_empty() {
        return Err("Empty size".to_string());
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num_part = &s[..split_idx];
    let unit_part = s[split_idx..].trim();
    if num_part.is_empty() {
        return Err(format!("Invalid size: {text:?}"));
    }
    let num: f64 = num_part
        .parse()
        .map_err(|_| format!("Invalid size: {text:?}"))?;
    if !num.is_finite() || num < 0.0 {
        return Err(format!("Invalid size: {text:?}"));
    }
    let mult: f64 = match unit_part {
        "" | "B" => 1.0,
        "K" | "KB" => 1_000.0,
        "KIB" => 1024.0,
        "M" | "MB" => 1_000_000.0,
        "MIB" => (1024.0_f64).powi(2),
        "G" | "GB" => 1_000_000_000.0,
        "GIB" => (1024.0_f64).powi(3),
        "T" | "TB" => 1_000_000_000_000.0,
        "TIB" => (1024.0_f64).powi(4),
        other => return Err(format!("Unknown unit: {other:?}")),
    };
    Ok((num * mult).round() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_size_parsing_and_formatting() {
        assert_eq!(parse_size_to_bytes("8GB").unwrap(), 8_000_000_000);
        assert_eq!(parse_size_to_bytes("500 MB").unwrap(), 500_000_000);
        assert_eq!(parse_size_to_bytes("1.5 GiB").unwrap(), (1.5 * 1024.0_f64.powi(3)) as u64);
        assert_eq!(format_bytes(1_500_000_000.0), "1.50 GB");
        assert_eq!(format_speed(2_400_000.0), "2.40 MB/s");
        assert!(parse_size_to_bytes("not-a-size").is_err());
    }

    #[test]
    fn test_domain_classification_and_custom_override() {
        assert_eq!(
            classify_domain("rr3---sn-5hne6n7s.googlevideo.com", &[]),
            ("YouTube".to_string(), "GoWATCH".to_string())
        );
        assert_eq!(
            classify_domain("static.xx.fbcdn.net", &[]),
            ("Facebook".to_string(), "GoSHARE".to_string())
        );
        assert_eq!(
            classify_domain("api.github.com", &[]),
            ("GitHub".to_string(), DEFAULT_POOL.to_string())
        );

        let custom = vec![DomainRule {
            pattern: "rr3---sn-5hne6n7s.googlevideo.com".to_string(),
            service: "YouTube 4K".to_string(),
            bucket: DEFAULT_POOL.to_string(),
            priority: 1,
        }];
        assert_eq!(
            classify_domain("rr3---sn-5hne6n7s.googlevideo.com", &custom),
            ("YouTube 4K".to_string(), DEFAULT_POOL.to_string())
        );
    }

    #[test]
    fn test_monotonic_counter_delta() {
        assert_eq!(compute_counter_delta(None, 5000), 0);
        assert_eq!(compute_counter_delta(Some(1000), 2500), 1500);
        assert_eq!(compute_counter_delta(Some(9000), 420), 420);
    }
}
